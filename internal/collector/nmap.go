// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// Nmap esegue nmap sulle reti indicate e ne interpreta l'output XML.
//
// Target: reti CIDR, indirizzi o nomi separati da spazi o virgole; IPv4 e
// IPv6 vengono scansionati in due passaggi (nmap richiede -6).
//
// Profili:
//   - discovery: solo host attivi (-sn), il più leggero;
//   - quick (predefinito): 100 porte più comuni con versione leggera;
//   - full: 1000 porte, versione e, se eseguito come root, fingerprint del SO.
//
// Opzioni: nmap_path, timing (0-5, predefinito 3), max_rate (pacchetti/s),
// ports (sostituisce --top-ports), exclude (host o reti da escludere).
type Nmap struct{}

func init() { Register(Nmap{}) }

func (Nmap) Kind() string { return "nmap" }

var hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
var portsRe = regexp.MustCompile(`^[0-9TU:,\-]+$`)

// splitTargets valida i target e li divide per famiglia. Rifiuta tutto ciò
// che potrebbe essere interpretato da nmap come un'opzione.
func splitTargets(s string) (v4, v6 []string, err error) {
	for _, t := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		switch {
		case strings.HasPrefix(t, "-"):
			return nil, nil, fmt.Errorf("target non valido %q", t)
		case strings.Contains(t, "/"):
			p, perr := netip.ParsePrefix(t)
			if perr != nil {
				return nil, nil, fmt.Errorf("rete non valida %q", t)
			}
			if p.Addr().Is4() {
				v4 = append(v4, p.Masked().String())
			} else {
				if p.Bits() < 112 {
					// Una /64 ha 2^64 indirizzi: in IPv6 si scansionano solo
					// reti piccole o indirizzi noti (i nodi si trovano via DNS, DHCP, SNMP).
					return nil, nil, fmt.Errorf("rete IPv6 %s troppo grande per una scansione (minimo /112)", t)
				}
				v6 = append(v6, p.Masked().String())
			}
		default:
			if a, aerr := netip.ParseAddr(t); aerr == nil {
				if a.Unmap().Is4() {
					v4 = append(v4, a.Unmap().String())
				} else {
					v6 = append(v6, a.String())
				}
			} else if hostnameRe.MatchString(t) {
				v4 = append(v4, t)
			} else {
				return nil, nil, fmt.Errorf("target non valido %q", t)
			}
		}
	}
	if len(v4)+len(v6) == 0 {
		return nil, nil, errors.New("nessun target")
	}
	return v4, v6, nil
}

func isRoot() bool { return runtime.GOOS != "windows" && os.Geteuid() == 0 }

// nmapArgs costruisce la riga di comando per un profilo.
func nmapArgs(src Source, ipv6, root bool) ([]string, error) {
	args := []string{"-oX", "-", "--host-timeout", "5m"}
	timing := "3"
	if t := src.Options["timing"]; t != "" {
		if n, err := strconv.Atoi(t); err != nil || n < 0 || n > 5 {
			return nil, fmt.Errorf("timing non valido %q", t)
		}
		timing = t
	}
	args = append(args, "-T"+timing)
	if r := src.Options["max_rate"]; r != "" {
		if n, err := strconv.Atoi(r); err != nil || n < 1 {
			return nil, fmt.Errorf("max_rate non valido %q", r)
		}
		args = append(args, "--max-rate", r)
	}
	if ex := src.Options["exclude"]; ex != "" {
		v4, v6, err := splitTargets(ex)
		if err != nil {
			return nil, fmt.Errorf("exclude: %w", err)
		}
		args = append(args, "--exclude", strings.Join(append(v4, v6...), ","))
	}
	if ipv6 {
		args = append(args, "-6")
	}
	scan := "-sT"
	if root {
		scan = "-sS"
	}
	ports := []string{"--top-ports", "100"}
	if p := src.Options["ports"]; p != "" {
		if !portsRe.MatchString(p) {
			return nil, fmt.Errorf("ports non valido %q", p)
		}
		ports = []string{"-p", p}
	}
	switch src.Profile {
	case "discovery":
		args = append(args, "-sn")
	case "", "quick":
		args = append(args, scan, "-sV", "--version-light")
		args = append(args, ports...)
	case "full":
		if src.Options["ports"] == "" {
			ports = []string{"--top-ports", "1000"}
		}
		args = append(args, scan, "-sV")
		args = append(args, ports...)
		if root {
			args = append(args, "-O", "--osscan-limit")
		}
	default:
		return nil, fmt.Errorf("profilo nmap sconosciuto %q (discovery, quick, full)", src.Profile)
	}
	return args, nil
}

// Collect esegue nmap e restituisce un asset per ogni host attivo.
func (Nmap) Collect(ctx context.Context, src Source, _ *creds.Entry) (*Result, error) {
	v4, v6, err := splitTargets(src.Target)
	if err != nil {
		return nil, fmt.Errorf("nmap: %w", err)
	}
	bin := src.Options["nmap_path"]
	if bin == "" {
		bin = "nmap"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return nil, fmt.Errorf("nmap non trovato (%s): installalo o imposta options.nmap_path", bin)
	}
	root := isRoot()
	res := &Result{}
	if !root && src.Profile == "full" {
		res.Warnings = append(res.Warnings, "nmap senza privilegi di root: niente fingerprint del sistema operativo")
	}
	for _, pass := range []struct {
		targets []string
		v6      bool
	}{{v4, false}, {v6, true}} {
		if len(pass.targets) == 0 {
			continue
		}
		args, err := nmapArgs(src, pass.v6, root)
		if err != nil {
			return nil, fmt.Errorf("nmap: %w", err)
		}
		args = append(args, "--")
		args = append(args, pass.targets...)
		cmd := exec.CommandContext(ctx, path, args...)
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("nmap: %v: %s", err, strings.TrimSpace(stderr.String()))
		}
		assets, err := ParseNmapXML(out.Bytes())
		if err != nil {
			return nil, err
		}
		res.Assets = append(res.Assets, assets...)
	}
	return res, nil
}

type nmapRun struct {
	Hosts []struct {
		Status struct {
			State string `xml:"state,attr"`
		} `xml:"status"`
		Addresses []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
			Vendor   string `xml:"vendor,attr"`
		} `xml:"address"`
		Hostnames []struct {
			Name string `xml:"name,attr"`
			Type string `xml:"type,attr"`
		} `xml:"hostnames>hostname"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   int    `xml:"portid,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name    string `xml:"name,attr"`
				Product string `xml:"product,attr"`
				Version string `xml:"version,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
		OSMatches []struct {
			Name     string `xml:"name,attr"`
			Accuracy int    `xml:"accuracy,attr"`
		} `xml:"os>osmatch"`
	} `xml:"host"`
}

// ParseNmapXML interpreta l'output di nmap -oX.
func ParseNmapXML(data []byte) ([]FoundAsset, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("nmap: XML non valido: %w", err)
	}
	var out []FoundAsset
	for _, h := range run.Hosts {
		if h.Status.State != "up" {
			continue
		}
		fi := FoundInterface{Kind: "unknown"}
		var vendor string
		for _, a := range h.Addresses {
			switch a.AddrType {
			case "ipv4", "ipv6":
				addr, _, err := ipaddr.Parse(a.Addr)
				if err != nil {
					continue
				}
				fi.IPs = append(fi.IPs, FoundIP{Addr: addr})
			case "mac":
				fi.MAC = strings.ToLower(a.Addr)
				vendor = a.Vendor
			}
		}
		if len(fi.IPs) == 0 {
			continue
		}
		name := fi.IPs[0].Addr.String()
		for _, hn := range h.Hostnames {
			if hn.Type == "PTR" || hn.Type == "user" {
				name = strings.TrimSuffix(hn.Name, ".")
				break
			}
		}
		fa := FoundAsset{
			Ref:        "nmap:" + fi.IPs[0].Addr.String(),
			Kind:       "unknown",
			Name:       name,
			Interfaces: []FoundInterface{fi},
			Scanned:    true,
			Raw:        map[string]any{"addresses": h.Addresses, "hostnames": h.Hostnames, "vendor": vendor, "os": h.OSMatches},
		}
		for _, m := range h.OSMatches {
			if m.Accuracy > fa.OSAccuracy {
				fa.OSName, fa.OSAccuracy = m.Name, m.Accuracy
			}
		}
		for _, p := range h.Ports {
			fa.Services = append(fa.Services, FoundService{
				Addr: fi.IPs[0].Addr, Proto: p.Protocol, Port: p.PortID, State: p.State.State,
				Name: p.Service.Name, Product: p.Service.Product, Version: p.Service.Version,
			})
		}
		out = append(out, fa)
	}
	return out, nil
}
