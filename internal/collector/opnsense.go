// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// OPNsense legge dal firewall le sue interfacce (che diventano reti
// importate e un asset di tipo apparato di rete), la tabella ARP e i lease
// DHCP di Kea o Dnsmasq.
//
// Target: https://firewall. Credenziale: Username = API key, Secret = API
// secret (utente con soli privilegi di lettura su Diagnostics, Status:
// Interfaces e i servizi DHCP). options.unknown = "ignore" come per DHCP.
type OPNsense struct{}

func init() { Register(OPNsense{}) }

func (OPNsense) Kind() string { return "opnsense" }

type opnClient struct {
	base string
	cred *creds.Entry
	http *http.Client
}

// errNotFound distingue un endpoint assente in questa versione.
var errNotFound = errors.New("endpoint non disponibile")

func (c *opnClient) call(ctx context.Context, method, path string, out any) error {
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(`{"current":1,"rowCount":-1,"searchPhrase":""}`)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.cred.Username, c.cred.Secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotFound
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%s: accesso negato (HTTP %d): controlla chiave e privilegi", path, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
	}
	return json.Unmarshal(data, out)
}

// first prova più varianti di un endpoint (snake_case e camelCase cambiano tra versioni).
func (c *opnClient) first(ctx context.Context, method string, out any, paths ...string) (string, error) {
	for _, p := range paths {
		err := c.call(ctx, method, p, out)
		if !errors.Is(err, errNotFound) {
			return p, err
		}
	}
	return "", errNotFound
}

func (OPNsense) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	if cred == nil || cred.Username == "" || cred.Secret == "" {
		return nil, errors.New("opnsense: serve una credenziale (API key e secret)")
	}
	u, err := url.Parse(strings.TrimRight(src.Target, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("opnsense: target non valido %q (atteso https://firewall)", src.Target)
	}
	hc, err := httpClient(src)
	if err != nil {
		return nil, fmt.Errorf("opnsense: %w", err)
	}
	c := &opnClient{base: u.String() + "/api", cred: cred, http: hc}
	res := &Result{BindingsUnknownIgnore: src.Options["unknown"] == "ignore"}

	// Interfacce del firewall: asset e reti importate.
	var ifs json.RawMessage
	if _, err := c.first(ctx, http.MethodGet, &ifs, "/interfaces/overview/export", "/interfaces/overview/interfaces_info"); err != nil {
		if strings.Contains(err.Error(), "accesso negato") {
			return nil, fmt.Errorf("opnsense: %w", err)
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("interfacce: %v", err))
	} else {
		fw, nets := parseOPNInterfaces(ifs, "opnsense:"+src.Name, u.Hostname())
		res.Assets = append(res.Assets, fw)
		res.Networks = append(res.Networks, nets...)
	}

	var arp json.RawMessage
	if _, err := c.first(ctx, http.MethodGet, &arp, "/diagnostics/interface/get_arp", "/diagnostics/interface/getArp"); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("ARP: %v", err))
	} else {
		res.Bindings = append(res.Bindings, ParseOPNRows(arp, "ip", "mac", "hostname")...)
	}

	leaseFound := false
	for _, ep := range []struct{ path, ip, mac, host string }{
		{"/kea/leases4/search", "address", "hwaddr", "hostname"},
		{"/dnsmasq/leases/search", "address", "hwaddr", "hostname"},
		{"/dhcpv4/leases/search_lease", "address", "mac", "hostname"},
	} {
		var leases json.RawMessage
		err := c.call(ctx, http.MethodPost, ep.path, &leases)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("lease %s: %v", ep.path, err))
			continue
		}
		leaseFound = true
		res.Bindings = append(res.Bindings, ParseOPNRows(leases, ep.ip, ep.mac, ep.host)...)
	}
	if !leaseFound {
		res.Warnings = append(res.Warnings, "nessun servizio DHCP con API di lease trovato")
	}
	if len(res.Assets) == 0 && len(res.Bindings) == 0 {
		return nil, fmt.Errorf("opnsense: nessun dato letto: %s", strings.Join(res.Warnings, "; "))
	}
	return res, nil
}

// ParseOPNRows estrae associazioni IP-MAC sia da un elenco JSON sia da una
// risposta di ricerca con "rows", con i nomi di campo indicati.
func ParseOPNRows(data json.RawMessage, ipKey, macKey, hostKey string) []FoundBinding {
	var rows []map[string]any
	if json.Unmarshal(data, &rows) != nil {
		var wrapped struct {
			Rows []map[string]any `json:"rows"`
		}
		if json.Unmarshal(data, &wrapped) != nil {
			return nil
		}
		rows = wrapped.Rows
	}
	var out []FoundBinding
	seen := map[string]bool{}
	for _, r := range rows {
		ip, _ := r[ipKey].(string)
		mac, _ := r[macKey].(string)
		a, _, err := ipaddr.Parse(ip)
		m := normMAC(mac)
		if err != nil || m == "" || seen[a.String()] {
			continue
		}
		if exp, ok := r["expired"].(bool); ok && exp {
			continue
		}
		seen[a.String()] = true
		host, _ := r[hostKey].(string)
		if host == "?" || host == "*" {
			host = ""
		}
		out = append(out, FoundBinding{IP: a, MAC: m, Hostname: host})
	}
	return out
}

// parseOPNInterfaces legge l'export delle interfacce in modo tollerante: il
// formato cambia tra le versioni. Cerca per ogni interfaccia gli elenchi
// ipv4/ipv6 con "ipaddr" (eventualmente con /prefisso) e "subnetbits".
func parseOPNInterfaces(data json.RawMessage, ref, host string) (FoundAsset, []FoundNetwork) {
	fw := FoundAsset{Ref: ref, Kind: "netdev", Name: host, OSName: "OPNsense"}
	var list []map[string]any
	if json.Unmarshal(data, &list) != nil {
		var obj map[string]map[string]any
		if json.Unmarshal(data, &obj) != nil {
			var wrapped struct {
				Rows []map[string]any `json:"rows"`
			}
			json.Unmarshal(data, &wrapped)
			list = wrapped.Rows
		} else {
			for k, v := range obj {
				if _, ok := v["identifier"]; !ok {
					v["identifier"] = k
				}
				list = append(list, v)
			}
		}
	}
	var nets []FoundNetwork
	for _, itf := range list {
		name := firstString(itf, "description", "identifier", "device")
		dev := firstString(itf, "device", "identifier")
		fi := FoundInterface{Name: dev, MAC: normMAC(firstString(itf, "macaddr", "macaddr_hw")), Kind: "port"}
		vlan, _ := strconv.Atoi(fmt.Sprint(itf["vlan_tag"]))
		if vlan >= 1 && vlan <= 4094 {
			fi.VLANs, fi.VLANsKnown = []FoundPortVLAN{{VLAN: vlan, Mode: "tagged"}}, true
		}
		for _, fam := range []string{"ipv4", "ipv6"} {
			addrs, _ := itf[fam].([]any)
			for _, x := range addrs {
				m, _ := x.(map[string]any)
				ipStr := firstString(m, "ipaddr", "address")
				plen := 0
				if bits, ok := m["subnetbits"].(float64); ok {
					plen = int(bits)
				}
				a, p, err := ipaddr.Parse(ipStr)
				if err != nil {
					continue
				}
				if p > 0 {
					plen = p
				}
				fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: plen})
				if plen > 0 && a.Scope != ipaddr.ScopeLinkLocal {
					if pfx, _, err := ipaddr.ParsePrefix(fmt.Sprintf("%s/%d", a.String(), plen)); err == nil {
						nets = append(nets, FoundNetwork{CIDR: pfx.String(), Name: name, VLANID: vlan, Gateway: a.String()})
					}
				}
			}
		}
		if fi.Name != "" {
			fw.Interfaces = append(fw.Interfaces, fi)
		}
	}
	markPrimary(fw.Interfaces)
	return fw, nets
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}
