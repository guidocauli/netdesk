// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// Arista legge switch Arista EOS tramite eAPI (JSON-RPC su HTTPS), con soli
// comandi "show": interfacce con IP, switchport e VLAN, vicini LLDP, tabella
// MAC, ARP di tutti i VRF, port-channel, MLAG e VXLAN (VNI, VTEP remoti,
// indirizzo del VTEP locale).
//
// Target: uno o più switch (https://leaf1 o solo il nome) separati da
// virgole. Credenziale: utente e password di un account in sola lettura
// (sugli switch: management api http-commands, protocol https).
// Opzioni: fdb_max_macs e arp_unknown come per SNMP.
type Arista struct{}

func init() { Register(Arista{}) }

func (Arista) Kind() string { return "arista" }

type eapiClient struct {
	url  string
	cred *creds.Entry
	http *http.Client
}

// eapiError è un errore restituito da EOS (comando non valido o non configurato).
type eapiError struct {
	Code    int
	Message string
}

func (e *eapiError) Error() string { return fmt.Sprintf("eAPI %d: %s", e.Code, e.Message) }

// run esegue comandi show e restituisce un risultato JSON per comando.
func (c *eapiClient) run(ctx context.Context, cmds ...string) ([]json.RawMessage, error) {
	for _, cmd := range cmds {
		if !strings.HasPrefix(cmd, "show ") {
			return nil, fmt.Errorf("comando non consentito: %q", cmd) // NetDesk legge soltanto
		}
	}
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "method": "runCmds", "id": "netdesk",
		"params": map[string]any{"version": 1, "cmds": cmds, "format": "json"},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.cred.Username, c.cred.Secret)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("accesso negato: controlla utente e password")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out struct {
		Result []json.RawMessage `json:"result"`
		Error  *eapiError        `json:"error"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("risposta eAPI non valida: %w", err)
	}
	if out.Error != nil {
		return nil, out.Error
	}
	if len(out.Result) != len(cmds) {
		return nil, fmt.Errorf("eAPI: %d risultati per %d comandi", len(out.Result), len(cmds))
	}
	return out.Result, nil
}

// optional esegue un comando che può mancare (funzione non configurata).
func (c *eapiClient) optional(ctx context.Context, cmd string, out any) (bool, error) {
	r, err := c.run(ctx, cmd)
	var ee *eapiError
	if errors.As(err, &ee) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(r[0], out)
}

var aristaCore = []string{
	"show version", "show hostname", "show interfaces", "show interfaces switchport", "show vlan",
	"show lldp neighbors detail", "show mac address-table", "show arp vrf all",
}

func eapiURL(target string) (string, error) {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("target non valido %q", target)
	}
	if u.Scheme == "http" {
		return "", errors.New("eAPI in chiaro (http) non consentito: le credenziali viaggerebbero in chiaro")
	}
	u.Path = "/command-api"
	return u.String(), nil
}

// Collect interroga ogni switch; uno irraggiungibile diventa un avviso.
func (Arista) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	if cred == nil || cred.Username == "" {
		return nil, errors.New("arista: serve una credenziale (utente e password eAPI)")
	}
	targets := strings.FieldsFunc(src.Target, func(r rune) bool { return r == ',' || r == ' ' })
	if len(targets) == 0 {
		return nil, errors.New("arista: nessuno switch in target")
	}
	maxMACs := 8
	if v := src.Options["fdb_max_macs"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("arista: fdb_max_macs non valido %q", v)
		}
		maxMACs = n
	}
	hc, err := httpClient(src)
	if err != nil {
		return nil, fmt.Errorf("arista: %w", err)
	}
	res := &Result{BindingsUnknownIgnore: src.Options["arp_unknown"] == "ignore"}
	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		u, err := eapiURL(t)
		if err != nil {
			return nil, fmt.Errorf("arista: %w", err)
		}
		c := &eapiClient{url: u, cred: cred, http: hc}
		host := t
		if pu, err := url.Parse(u); err == nil {
			host = pu.Hostname()
		}
		dev, err := pollArista(ctx, c, "arista:"+src.Name+"/"+host, maxMACs)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", t, err))
			continue
		}
		res.Assets = append(res.Assets, dev.asset)
		res.Links = append(res.Links, dev.links...)
		res.Bindings = append(res.Bindings, dev.arp...)
		res.PolledRefs = append(res.PolledRefs, dev.asset.Ref)
		res.Warnings = append(res.Warnings, dev.warnings...)
	}
	if len(res.Assets) == 0 {
		return nil, fmt.Errorf("arista: nessuno switch letto: %s", strings.Join(res.Warnings, "; "))
	}
	return res, nil
}

func pollArista(ctx context.Context, c *eapiClient, ref string, maxMACs int) (*polled, error) {
	r, err := c.run(ctx, aristaCore...)
	if err != nil {
		return nil, err
	}
	p, err := parseAristaCore(ref, r, maxMACs)
	if err != nil {
		return nil, err
	}
	// Funzioni facoltative: un errore eAPI significa "non configurato".
	var pc aristaPortChannels
	if ok, err := c.optional(ctx, "show port-channel", &pc); err != nil {
		return nil, err
	} else if ok {
		applyPortChannels(&p.asset, pc)
	}
	var ml aristaMLAG
	if ok, err := c.optional(ctx, "show mlag", &ml); err != nil {
		return nil, err
	} else if ok {
		p.asset.MLAGKnown = true
	}
	if ml.State != "" && ml.State != "disabled" {
		p.asset.MLAG = &FoundMLAG{DomainID: ml.DomainID, PeerAddress: ml.PeerAddress, PeerLink: ml.PeerLink,
			LocalInterface: ml.LocalInterface, State: ml.State}
	}
	var vni aristaVNI
	var vtep aristaVTEP
	var vxi aristaVxlanIntf
	okVNI, err := c.optional(ctx, "show vxlan vni", &vni)
	if err != nil {
		return nil, err
	}
	if okVNI {
		if _, err := c.optional(ctx, "show vxlan vtep", &vtep); err != nil {
			return nil, err
		}
		if _, err := c.optional(ctx, "show interfaces Vxlan1", &vxi); err != nil {
			return nil, err
		}
		applyVXLAN(&p.asset, vni, vtep, vxi)
	}
	return p, nil
}

// --- strutture delle risposte EOS (solo i campi usati) ---

type aristaVersion struct {
	ModelName        string `json:"modelName"`
	Version          string `json:"version"`
	SerialNumber     string `json:"serialNumber"`
	SystemMacAddress string `json:"systemMacAddress"`
}

type aristaHostname struct {
	Hostname string `json:"hostname"`
	FQDN     string `json:"fqdn"`
}

type aristaInterfaces struct {
	Interfaces map[string]struct {
		Name             string `json:"name"`
		PhysicalAddress  string `json:"physicalAddress"`
		LineProtocol     string `json:"lineProtocolStatus"`
		InterfaceAddress []struct {
			PrimaryIP struct {
				Address string `json:"address"`
				MaskLen int    `json:"maskLen"`
			} `json:"primaryIp"`
			Secondary []struct {
				Address string `json:"address"`
				MaskLen int    `json:"maskLen"`
			} `json:"secondaryIpsOrderedList"`
		} `json:"interfaceAddress"`
	} `json:"interfaces"`
}

type aristaSwitchports struct {
	Switchports map[string]struct {
		Info struct {
			Mode         string `json:"mode"`
			AccessVlanID int    `json:"accessVlanId"`
			NativeVlanID int    `json:"trunkingNativeVlanId"`
			TrunkAllowed string `json:"trunkAllowedVlans"`
			Enabled      *bool  `json:"enabled"`
		} `json:"switchportInfo"`
	} `json:"switchports"`
}

type aristaVlans struct {
	Vlans map[string]struct {
		Name       string                     `json:"name"`
		Status     string                     `json:"status"`
		Interfaces map[string]json.RawMessage `json:"interfaces"`
	} `json:"vlans"`
}

type aristaLLDP struct {
	Neighbors map[string]struct {
		Info []struct {
			SystemName  string `json:"systemName"`
			ChassisID   string `json:"chassisId"`
			ChassisType string `json:"chassisIdType"`
			Port        struct {
				ID          string `json:"interfaceId"`
				IDType      string `json:"interfaceIdType"`
				Description string `json:"interfaceDescription"`
			} `json:"neighborInterfaceInfo"`
			Mgmt []struct {
				Address string `json:"address"`
				Type    string `json:"addressType"`
			} `json:"managementAddresses"`
		} `json:"lldpNeighborInfo"`
	} `json:"lldpNeighbors"`
}

type aristaMACs struct {
	Unicast struct {
		Entries []struct {
			MAC       string `json:"macAddress"`
			VLAN      int    `json:"vlanId"`
			Interface string `json:"interface"`
			Type      string `json:"entryType"`
		} `json:"tableEntries"`
	} `json:"unicastTable"`
}

type aristaARPEntry struct {
	Address   string `json:"address"`
	HWAddress string `json:"hwAddress"`
	Interface string `json:"interface"`
}

type aristaARP struct {
	VRFs map[string]struct {
		Neighbors []aristaARPEntry `json:"ipV4Neighbors"`
	} `json:"vrfs"`
	Neighbors []aristaARPEntry `json:"ipV4Neighbors"` // "show ip arp" senza VRF
}

type aristaPortChannels struct {
	PortChannels map[string]struct {
		Active   map[string]json.RawMessage `json:"activePorts"`
		Inactive map[string]json.RawMessage `json:"inactivePorts"`
	} `json:"portChannels"`
}

type aristaMLAG struct {
	State          string `json:"state"`
	DomainID       string `json:"domainId"`
	PeerAddress    string `json:"peerAddress"`
	PeerLink       string `json:"peerLink"`
	LocalInterface string `json:"localInterface"`
}

type aristaVNI struct {
	Intfs map[string]struct {
		Bindings map[string]struct {
			VLAN int `json:"vlan"`
		} `json:"vniBindings"`
		BindingsToVRF map[string]struct {
			VRF  string `json:"vrfName"`
			VLAN int    `json:"vlan"`
		} `json:"vniBindingsToVrf"`
	} `json:"vxlanIntfs"`
}

type aristaVTEP struct {
	Interfaces map[string]struct {
		VTEPs []string `json:"vteps"`
	} `json:"interfaces"`
}

type aristaVxlanIntf struct {
	Interfaces map[string]struct {
		SrcIPIntf string `json:"srcIpIntf"`
		SrcIPAddr string `json:"srcIpAddr"`
	} `json:"interfaces"`
}

// parseAristaCore interpreta i risultati dei comandi principali, nell'ordine di aristaCore.
func parseAristaCore(ref string, r []json.RawMessage, maxMACs int) (*polled, error) {
	var ver aristaVersion
	var hn aristaHostname
	var ifs aristaInterfaces
	var sw aristaSwitchports
	var vl aristaVlans
	var lldp aristaLLDP
	var macs aristaMACs
	var arp aristaARP
	for i, dst := range []any{&ver, &hn, &ifs, &sw, &vl, &lldp, &macs, &arp} {
		if err := json.Unmarshal(r[i], dst); err != nil {
			return nil, fmt.Errorf("%s: %w", aristaCore[i], err)
		}
	}
	// Un nome non configurato ("localhost") non identifica lo switch: si usa
	// l'indirizzo interrogato.
	name := ""
	for _, n := range []string{hn.FQDN, hn.Hostname} {
		if n != "" && !strings.HasPrefix(strings.ToLower(n), "localhost") {
			name = n
			break
		}
	}
	if name == "" {
		name = ref[strings.LastIndex(ref, "/")+1:]
	}
	p := &polled{asset: FoundAsset{Ref: ref, Kind: "netdev", Name: name,
		OSName: strings.TrimSpace("Arista EOS " + ver.Version), OSVersion: ver.Version,
		Raw: map[string]any{"model": ver.ModelName, "serial": ver.SerialNumber, "mac": ver.SystemMacAddress}}}

	// Interfacce in ordine di nome, con tutti gli IP (primario e secondari).
	names := make([]string, 0, len(ifs.Interfaces))
	for n := range ifs.Interfaces {
		names = append(names, n)
	}
	sort.Strings(names)
	pos := map[string]int{}
	for _, n := range names {
		it := ifs.Interfaces[n]
		fi := FoundInterface{Name: n, MAC: normMAC(it.PhysicalAddress), Kind: "port"}
		if it.LineProtocol != "" && it.LineProtocol != "up" {
			fi.Kind = "port-down"
		}
		for _, a := range it.InterfaceAddress {
			if ip, _, err := ipaddr.Parse(a.PrimaryIP.Address); err == nil && !ip.IP.IsUnspecified() {
				fi.IPs = append(fi.IPs, FoundIP{Addr: ip, PrefixLen: a.PrimaryIP.MaskLen})
			}
			for _, s := range a.Secondary {
				if ip, _, err := ipaddr.Parse(s.Address); err == nil {
					fi.IPs = append(fi.IPs, FoundIP{Addr: ip, PrefixLen: s.MaskLen})
				}
			}
		}
		pos[n] = len(p.asset.Interfaces)
		p.asset.Interfaces = append(p.asset.Interfaces, fi)
	}
	markPrimary(p.asset.Interfaces)

	// VLAN definite sullo switch.
	p.asset.VLANsKnown = true
	allVLANs := []int{}
	for id, v := range vl.Vlans {
		n, err := strconv.Atoi(id)
		if err != nil || n < 1 || n > 4094 {
			continue
		}
		p.asset.VLANs = append(p.asset.VLANs, FoundVLAN{ID: n, Name: v.Name})
		allVLANs = append(allVLANs, n)
	}
	sort.Slice(p.asset.VLANs, func(i, j int) bool { return p.asset.VLANs[i].ID < p.asset.VLANs[j].ID })
	sort.Ints(allVLANs)

	// Switchport: access, oppure trunk con VLAN native e consentite.
	for n, s := range sw.Switchports {
		i, ok := pos[n]
		if !ok {
			continue
		}
		fi := &p.asset.Interfaces[i]
		fi.VLANsKnown = true
		switch s.Info.Mode {
		case "trunk":
			if s.Info.NativeVlanID > 0 {
				fi.VLANs = append(fi.VLANs, FoundPortVLAN{VLAN: s.Info.NativeVlanID, Mode: "native"})
			}
			allowed, err := parseVLANRange(s.Info.TrunkAllowed, allVLANs)
			if err != nil {
				p.warnings = append(p.warnings, fmt.Sprintf("%s %s: %v", name, n, err))
			}
			for _, v := range allowed {
				if v != s.Info.NativeVlanID {
					fi.VLANs = append(fi.VLANs, FoundPortVLAN{VLAN: v, Mode: "tagged"})
				}
			}
		default: // access e varianti (dot1q-tunnel ecc.) hanno una VLAN non taggata
			if s.Info.AccessVlanID > 0 {
				fi.VLANs = append(fi.VLANs, FoundPortVLAN{VLAN: s.Info.AccessVlanID, Mode: "access"})
			}
		}
	}
	// Le SVI (VlanNNN) appartengono alla loro VLAN.
	for i := range p.asset.Interfaces {
		fi := &p.asset.Interfaces[i]
		if v, ok := strings.CutPrefix(fi.Name, "Vlan"); ok {
			if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 4094 {
				fi.VLANsKnown = true
				fi.VLANs = []FoundPortVLAN{{VLAN: n, Mode: "access"}}
				fi.Kind = "svi"
			}
		}
	}

	// LLDP.
	uplinks := map[string]bool{}
	for port, nb := range lldp.Neighbors {
		for _, n := range nb.Info {
			l := FoundLink{LocalRef: ref, LocalPort: port, Method: "lldp", RemoteName: n.SystemName}
			if n.ChassisType == "" || n.ChassisType == "macAddress" {
				l.RemoteMAC = normMAC(n.ChassisID)
			}
			l.RemotePort = n.Port.ID
			if n.Port.IDType == "macAddress" {
				l.RemotePort = normMAC(n.Port.ID)
			}
			if n.Port.IDType == "local" && n.Port.Description != "" {
				l.RemotePort = n.Port.Description
			}
			for _, m := range n.Mgmt {
				if a, _, err := ipaddr.Parse(m.Address); err == nil && a.Family == ipaddr.V4 {
					l.RemoteIP = a.String()
					break
				}
			}
			uplinks[port] = true
			p.links = append(p.links, l)
		}
	}

	// Tabella MAC: come per SNMP, si saltano uplink e porte affollate.
	byPort := map[string][]FoundLink{}
	for _, e := range macs.Unicast.Entries {
		mac := normMAC(e.MAC)
		if mac == "" || e.Interface == "" || strings.HasPrefix(e.Interface, "Vxlan") || strings.HasPrefix(e.Interface, "Router") ||
			strings.HasPrefix(e.Interface, "Switch") || strings.HasPrefix(e.Interface, "Cpu") {
			continue
		}
		byPort[e.Interface] = append(byPort[e.Interface], FoundLink{LocalRef: ref, LocalPort: e.Interface,
			RemoteMAC: mac, Method: "fdb", VLAN: e.VLAN})
	}
	for port, ls := range byPort {
		if uplinks[port] || len(ls) > maxMACs {
			continue
		}
		p.links = append(p.links, ls...)
	}

	// ARP di tutti i VRF.
	entries := append([]aristaARPEntry{}, arp.Neighbors...)
	for _, v := range arp.VRFs {
		entries = append(entries, v.Neighbors...)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		a, _, err := ipaddr.Parse(e.Address)
		mac := normMAC(e.HWAddress)
		if err != nil || mac == "" || seen[a.String()] {
			continue
		}
		seen[a.String()] = true
		p.arp = append(p.arp, FoundBinding{IP: a, MAC: mac})
	}
	return p, nil
}

// parseVLANRange interpreta "ALL", "NONE" o un elenco come "1-10,20,30-32".
func parseVLANRange(s string, all []int) ([]int, error) {
	s = strings.TrimSpace(s)
	switch strings.ToUpper(s) {
	case "ALL":
		return all, nil
	case "", "NONE":
		return nil, nil
	}
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return out, fmt.Errorf("elenco VLAN non valido %q", s)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return out, fmt.Errorf("intervallo VLAN non valido %q", part)
			}
		}
		if a < 1 || b > 4094 {
			return out, fmt.Errorf("VLAN fuori intervallo %q", part)
		}
		for v := a; v <= b; v++ {
			out = append(out, v)
		}
	}
	return out, nil
}

// applyPortChannels collega le porte membro al loro port-channel.
func applyPortChannels(a *FoundAsset, pc aristaPortChannels) {
	member := map[string]string{}
	for name, ch := range pc.PortChannels {
		for m := range ch.Active {
			member[m] = name
		}
		for m := range ch.Inactive {
			member[m] = name
		}
	}
	for i := range a.Interfaces {
		if parent, ok := member[a.Interfaces[i].Name]; ok {
			a.Interfaces[i].Parent = parent
		}
	}
}

// applyVXLAN registra i VNI con VLAN o VRF, i VTEP remoti e l'indirizzo
// del VTEP locale (preso dall'interfaccia sorgente, di solito un Loopback).
func applyVXLAN(a *FoundAsset, vni aristaVNI, vtep aristaVTEP, vxi aristaVxlanIntf) {
	a.VNIsKnown = true
	for intf, v := range vni.Intfs {
		src := ""
		if x, ok := vxi.Interfaces[intf]; ok {
			src = x.SrcIPAddr
			if src == "" && x.SrcIPIntf != "" {
				for _, fi := range a.Interfaces {
					if fi.Name == x.SrcIPIntf && len(fi.IPs) > 0 {
						src = fi.IPs[0].Addr.String()
					}
				}
			}
		}
		remotes := append([]string{}, vtep.Interfaces[intf].VTEPs...)
		sort.Strings(remotes)
		for id, b := range v.Bindings {
			if n, err := strconv.Atoi(id); err == nil {
				a.VNIs = append(a.VNIs, FoundVNI{VNI: n, VLAN: b.VLAN, SourceIP: src, RemoteVTEPs: remotes})
			}
		}
		for id, b := range v.BindingsToVRF {
			if n, err := strconv.Atoi(id); err == nil {
				a.VNIs = append(a.VNIs, FoundVNI{VNI: n, VLAN: b.VLAN, VRF: b.VRF, SourceIP: src, RemoteVTEPs: remotes})
			}
		}
	}
	sort.Slice(a.VNIs, func(i, j int) bool { return a.VNIs[i].VNI < a.VNIs[j].VNI })
}
