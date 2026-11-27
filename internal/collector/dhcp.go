// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// DHCP legge i lease attivi come associazioni IP-MAC.
//
// options.format:
//   - kea: target = URL del Kea Control Agent (http://kea:8000/), richiede
//     l'hook lease_cmds; options.v6 = "true" legge anche i lease IPv6.
//     Credenziale facoltativa per l'autenticazione basic.
//   - isc: target = percorso del file dhcpd.leases sull'host di NetDesk.
//   - dnsmasq: target = percorso del file dnsmasq.leases.
//
// options.unknown = "ignore" non crea asset provvisori per i client sconosciuti
// (utile sulle reti dei client); predefinito: provvisori, come le scansioni.
type DHCP struct{}

func init() { Register(DHCP{}) }

func (DHCP) Kind() string { return "dhcp" }

var nowFunc = time.Now

func (DHCP) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	res := &Result{BindingsUnknownIgnore: src.Options["unknown"] == "ignore"}
	var err error
	switch src.Options["format"] {
	case "kea":
		res.Bindings, err = keaLeases(ctx, src, cred)
	case "isc":
		res.Bindings, err = readLeaseFile(src.Target, ParseISCLeases)
	case "dnsmasq":
		res.Bindings, err = readLeaseFile(src.Target, ParseDnsmasqLeases)
	default:
		return nil, fmt.Errorf("dhcp: options.format deve essere kea, isc o dnsmasq")
	}
	if err != nil {
		return nil, fmt.Errorf("dhcp: %w", err)
	}
	return res, nil
}

func readLeaseFile(path string, parse func(io.Reader, time.Time) ([]FoundBinding, error)) ([]FoundBinding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parse(io.LimitReader(f, 256<<20), nowFunc())
}

// ParseDnsmasqLeases interpreta "scadenza mac ip hostname clientid" per riga;
// scadenza 0 = lease permanente. I lease scaduti sono ignorati.
func ParseDnsmasqLeases(r io.Reader, now time.Time) ([]FoundBinding, error) {
	var out []FoundBinding
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[0] == "duid" {
			continue
		}
		exp, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || (exp != 0 && time.Unix(exp, 0).Before(now)) {
			continue
		}
		a, _, err := ipaddr.Parse(f[2])
		if err != nil {
			continue
		}
		b := FoundBinding{IP: a, MAC: normMAC(f[1])}
		if len(f) > 3 && f[3] != "*" {
			b.Hostname = f[3]
		}
		out = append(out, b)
	}
	return out, sc.Err()
}

// ParseISCLeases interpreta dhcpd.leases. Il file è un registro in aggiunta:
// per ogni IP vale l'ultimo blocco; si tengono solo i lease attivi non scaduti.
func ParseISCLeases(r io.Reader, now time.Time) ([]FoundBinding, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	type lease struct {
		b      FoundBinding
		active bool
		ends   time.Time
	}
	last := map[string]lease{}
	var order []string
	var cur *lease
	var curIP string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "#") || line == "":
		case strings.HasPrefix(line, "lease ") && strings.HasSuffix(line, "{"):
			f := strings.Fields(line)
			a, _, err := ipaddr.Parse(f[1])
			if err != nil {
				cur = nil
				continue
			}
			curIP = a.String()
			cur = &lease{b: FoundBinding{IP: a}}
		case line == "}":
			if cur != nil {
				if _, ok := last[curIP]; !ok {
					order = append(order, curIP)
				}
				last[curIP] = *cur
			}
			cur = nil
		case cur != nil:
			line = strings.TrimSuffix(line, ";")
			switch {
			case strings.HasPrefix(line, "hardware ethernet "):
				cur.b.MAC = normMAC(strings.TrimPrefix(line, "hardware ethernet "))
			case strings.HasPrefix(line, "client-hostname "):
				cur.b.Hostname = strings.Trim(strings.TrimPrefix(line, "client-hostname "), `"`)
			case strings.HasPrefix(line, "binding state "):
				cur.active = strings.TrimPrefix(line, "binding state ") == "active"
			case strings.HasPrefix(line, "ends "):
				// "ends 4 2026/11/21 10:00:00" (UTC) oppure "ends never"
				f := strings.Fields(line)
				if len(f) >= 4 {
					if t, err := time.Parse("2006/01/02 15:04:05", f[2]+" "+f[3]); err == nil {
						cur.ends = t
					}
				}
			}
		}
	}
	var out []FoundBinding
	for _, ip := range order {
		l := last[ip]
		if !l.active || l.b.MAC == "" || (!l.ends.IsZero() && l.ends.Before(now)) {
			continue
		}
		out = append(out, l.b)
	}
	return out, nil
}

func normMAC(s string) string {
	if hw, err := net.ParseMAC(strings.TrimSpace(s)); err == nil {
		return hw.String()
	}
	return ""
}

// keaLeases interroga il Kea Control Agent.
func keaLeases(ctx context.Context, src Source, cred *creds.Entry) ([]FoundBinding, error) {
	if !strings.HasPrefix(src.Target, "http://") && !strings.HasPrefix(src.Target, "https://") {
		return nil, fmt.Errorf("target Kea non valido %q (http(s)://host:8000/)", src.Target)
	}
	client, err := httpClient(src)
	if err != nil {
		return nil, err
	}
	cmds := [][2]string{{"lease4-get-all", "dhcp4"}}
	if src.Options["v6"] == "true" {
		cmds = append(cmds, [2]string{"lease6-get-all", "dhcp6"})
	}
	var out []FoundBinding
	for _, c := range cmds {
		body, _ := json.Marshal(map[string]any{"command": c[0], "service": []string{c[1]}})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, src.Target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if cred != nil && cred.Username != "" {
			req.SetBasicAuth(cred.Username, cred.Secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: HTTP %d", c[0], resp.StatusCode)
		}
		b, err := ParseKeaLeases(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c[0], err)
		}
		out = append(out, b...)
	}
	return out, nil
}

// ParseKeaLeases interpreta la risposta di lease4-get-all / lease6-get-all.
// result 3 = nessun lease; si tengono i lease nello stato 0 (assegnato).
func ParseKeaLeases(data []byte) ([]FoundBinding, error) {
	var resp []struct {
		Result    int    `json:"result"`
		Text      string `json:"text"`
		Arguments struct {
			Leases []struct {
				IP       string `json:"ip-address"`
				HW       string `json:"hw-address"`
				Hostname string `json:"hostname"`
				State    int    `json:"state"`
			} `json:"leases"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("risposta Kea non valida: %w", err)
	}
	var out []FoundBinding
	for _, r := range resp {
		switch r.Result {
		case 0:
		case 3:
			continue
		default:
			return nil, errors.New("Kea: " + r.Text)
		}
		for _, l := range r.Arguments.Leases {
			a, _, err := ipaddr.Parse(l.IP)
			if err != nil || l.State != 0 {
				continue
			}
			out = append(out, FoundBinding{IP: a, MAC: normMAC(l.HW), Hostname: strings.TrimSuffix(l.Hostname, ".")})
		}
	}
	return out, nil
}
