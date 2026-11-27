// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// Proxmox raccoglie nodi e VM da un cluster Proxmox VE 8+ tramite API,
// con tutti gli indirizzi riportati dal QEMU guest agent.
//
// Credenziale attesa: Username = "utente@realm!tokenid", Secret = token.
// Al token basta il ruolo PVEAuditor più VM.Monitor per il guest agent.
type Proxmox struct{}

func init() { Register(Proxmox{}) }

func (Proxmox) Kind() string { return "proxmox" }

type pveClient struct {
	base string
	auth string
	http *http.Client
}

func newPVEClient(src Source, cred *creds.Entry) (*pveClient, error) {
	if cred == nil || cred.Username == "" || cred.Secret == "" {
		return nil, errors.New("proxmox: serve una credenziale con token API (utente@realm!tokenid + segreto)")
	}
	u, err := url.Parse(strings.TrimRight(src.Target, "/"))
	if err != nil || u.Scheme != "https" {
		return nil, fmt.Errorf("proxmox: target non valido %q (atteso https://host:8006)", src.Target)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if src.CAFile != "" {
		pem, err := os.ReadFile(src.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("proxmox: nessun certificato valido in %s", src.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	if src.Insecure {
		tlsCfg.InsecureSkipVerify = true
	}
	return &pveClient{
		base: u.String() + "/api2/json",
		auth: "PVEAPIToken=" + cred.Username + "=" + cred.Secret,
		http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}},
	}, nil
}

func (c *pveClient) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return err
	}
	return json.Unmarshal(env.Data, out)
}

type pveNode struct {
	Node   string `json:"node"`
	Status string `json:"status"`
}

type pveGuest struct {
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Template any    `json:"template"` // 1 o "1" a seconda della versione
}

func (g pveGuest) isTemplate() bool {
	switch v := g.Template.(type) {
	case float64:
		return v == 1
	case string:
		return v == "1"
	case bool:
		return v
	}
	return false
}

type pveNodeIface struct {
	Iface         string `json:"iface"`
	Type          string `json:"type"`
	VlanID        any    `json:"vlan-id"`
	VlanRawDevice string `json:"vlan-raw-device"`
	Slaves        string `json:"slaves"`
	BridgePorts   string `json:"bridge_ports"`
	CIDR          string `json:"cidr"`
	Address       string `json:"address"`
	Netmask       string `json:"netmask"`
	CIDR6         string `json:"cidr6"`
	Address6      string `json:"address6"`
	Netmask6      any    `json:"netmask6"`
}

// Collect legge nodi (con i loro indirizzi), VM e container; per i guest
// accesi legge tutte le interfacce dal guest agent o da LXC. I template sono
// esclusi. Con options.import_sdn diverso da "false" importa anche le reti SDN.
//
// I riferimenti non contengono il nodo, così una VM migrata resta lo stesso
// asset: proxmox:<sorgente>/qemu/<vmid>, proxmox:<sorgente>/lxc/<vmid>,
// proxmox:<sorgente>/node/<nodo>.
func (Proxmox) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	c, err := newPVEClient(src, cred)
	if err != nil {
		return nil, err
	}
	var nodes []pveNode
	if err := c.get(ctx, "/nodes", &nodes); err != nil {
		return nil, fmt.Errorf("proxmox: elenco nodi: %w", err)
	}
	prefix := "proxmox:" + src.Name
	res := &Result{}
	for _, n := range nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hostRef := prefix + "/node/" + n.Node
		node := FoundAsset{Ref: hostRef, Kind: "hypervisor", Name: n.Node, Raw: n}
		if n.Status != "online" {
			res.Warnings = append(res.Warnings, "nodo "+n.Node+" non online")
			res.Assets = append(res.Assets, node)
			continue
		}
		var nifs []pveNodeIface
		if err := c.get(ctx, "/nodes/"+url.PathEscape(n.Node)+"/network", &nifs); err == nil {
			node.Interfaces = nodeInterfaces(nifs)
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("rete del nodo %s: %v", n.Node, err))
		}
		res.Assets = append(res.Assets, node)

		var vms []pveGuest
		if err := c.get(ctx, "/nodes/"+url.PathEscape(n.Node)+"/qemu", &vms); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("VM del nodo %s: %v", n.Node, err))
		}
		for _, vm := range vms {
			if vm.isTemplate() {
				continue
			}
			res.Assets = append(res.Assets, c.collectQEMU(ctx, n.Node, prefix, hostRef, vm, res))
		}

		var cts []pveGuest
		if err := c.get(ctx, "/nodes/"+url.PathEscape(n.Node)+"/lxc", &cts); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("container del nodo %s: %v", n.Node, err))
		}
		for _, ct := range cts {
			if ct.isTemplate() {
				continue
			}
			res.Assets = append(res.Assets, c.collectLXC(ctx, n.Node, prefix, hostRef, ct, res))
		}
	}
	if src.Options["import_sdn"] != "false" {
		res.Networks = append(res.Networks, c.collectSDN(ctx, res)...)
	}
	return res, nil
}

func (c *pveClient) collectQEMU(ctx context.Context, node, prefix, hostRef string, vm pveGuest, res *Result) FoundAsset {
	base := fmt.Sprintf("/nodes/%s/qemu/%d", url.PathEscape(node), vm.VMID)
	fa := FoundAsset{Ref: fmt.Sprintf("%s/qemu/%d", prefix, vm.VMID), Kind: "vm", Name: vm.Name, HostRef: hostRef}
	if fa.Name == "" {
		fa.Name = fmt.Sprintf("vm%d", vm.VMID)
	}
	var cfg map[string]any
	if err := c.get(ctx, base+"/config", &cfg); err == nil {
		fa.VMUUID = smbiosUUID(cfg)
		fa.Interfaces = configNICs(cfg)
	} else {
		res.Warnings = append(res.Warnings, fmt.Sprintf("configurazione VM %d: %v", vm.VMID, err))
	}
	raw := map[string]any{"vm": vm, "node": node, "config": cfg}
	if vm.Status == "running" {
		var agent struct {
			Result json.RawMessage `json:"result"`
		}
		if err := c.get(ctx, base+"/agent/network-get-interfaces", &agent); err == nil {
			if ifs, perr := ParseGuestAgentInterfaces(agent.Result); perr == nil {
				fa.Interfaces = mergeNICs(fa.Interfaces, ifs)
			}
			raw["agent"] = agent.Result
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("guest agent %s (%d): %v", fa.Name, vm.VMID, err))
		}
		var osinfo struct {
			Result struct {
				PrettyName string `json:"pretty-name"`
				VersionID  string `json:"version-id"`
			} `json:"result"`
		}
		if err := c.get(ctx, base+"/agent/get-osinfo", &osinfo); err == nil {
			fa.OSName, fa.OSVersion = osinfo.Result.PrettyName, osinfo.Result.VersionID
		}
	}
	fa.Raw = raw
	return fa
}

func (c *pveClient) collectLXC(ctx context.Context, node, prefix, hostRef string, ct pveGuest, res *Result) FoundAsset {
	base := fmt.Sprintf("/nodes/%s/lxc/%d", url.PathEscape(node), ct.VMID)
	fa := FoundAsset{Ref: fmt.Sprintf("%s/lxc/%d", prefix, ct.VMID), Kind: "container", Name: ct.Name, HostRef: hostRef}
	if fa.Name == "" {
		fa.Name = fmt.Sprintf("ct%d", ct.VMID)
	}
	var cfg map[string]any
	if err := c.get(ctx, base+"/config", &cfg); err == nil {
		fa.Interfaces = lxcConfigNICs(cfg)
		if os, ok := cfg["ostype"].(string); ok {
			fa.OSName = os
		}
	} else {
		res.Warnings = append(res.Warnings, fmt.Sprintf("configurazione container %d: %v", ct.VMID, err))
	}
	raw := map[string]any{"ct": ct, "node": node, "config": cfg}
	if ct.Status == "running" {
		var live json.RawMessage
		if err := c.get(ctx, base+"/interfaces", &live); err == nil {
			if ifs, perr := ParseLXCInterfaces(live); perr == nil {
				fa.Interfaces = mergeNICs(fa.Interfaces, ifs)
			}
			raw["interfaces"] = live
		}
	}
	fa.Raw = raw
	return fa
}

func (c *pveClient) collectSDN(ctx context.Context, res *Result) []FoundNetwork {
	var vnets []struct {
		VNet  string `json:"vnet"`
		Zone  string `json:"zone"`
		Tag   int    `json:"tag"`
		Alias string `json:"alias"`
	}
	if err := c.get(ctx, "/cluster/sdn/vnets", &vnets); err != nil {
		return nil // SDN non configurato o permessi assenti: nessuna rete da importare
	}
	// Il "tag" di un vnet è una VLAN nelle zone vlan e qinq, un VNI nelle zone vxlan ed evpn.
	var zones []struct {
		Zone string `json:"zone"`
		Type string `json:"type"`
	}
	zoneType := map[string]string{}
	if err := c.get(ctx, "/cluster/sdn/zones", &zones); err == nil {
		for _, z := range zones {
			zoneType[z.Zone] = z.Type
		}
	} else {
		res.Warnings = append(res.Warnings, fmt.Sprintf("zone SDN: %v (tag dei vnet trattati come VLAN)", err))
	}
	var out []FoundNetwork
	for _, v := range vnets {
		var subnets []struct {
			CIDR    string `json:"cidr"`
			Gateway string `json:"gateway"`
		}
		if err := c.get(ctx, "/cluster/sdn/vnets/"+url.PathEscape(v.VNet)+"/subnets", &subnets); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("subnet SDN %s: %v", v.VNet, err))
			continue
		}
		name := v.VNet
		if v.Alias != "" {
			name = v.VNet + " (" + v.Alias + ")"
		}
		for _, sn := range subnets {
			if _, _, err := ipaddr.ParsePrefix(sn.CIDR); err != nil {
				continue
			}
			fn := FoundNetwork{CIDR: sn.CIDR, Name: name, Gateway: sn.Gateway}
			switch zoneType[v.Zone] {
			case "vxlan", "evpn":
				fn.VNI = v.Tag
			case "simple":
			default:
				fn.VLANID = v.Tag
			}
			out = append(out, fn)
		}
	}
	return out
}

// nodeInterfaces converte la configurazione di rete di un nodo: tutte le
// interfacce (anche senza IP, servono alla gerarchia), i membri di bond e
// bridge con il loro padre, e le interfacce VLAN con la VLAN e la scheda su
// cui viaggiano (vmbr0.1008, oppure vlan-id e vlan-raw-device).
func nodeInterfaces(nifs []pveNodeIface) []FoundInterface {
	parent := map[string]string{}
	for _, n := range nifs {
		for _, m := range strings.Fields(n.Slaves + " " + n.BridgePorts) {
			if m != "none" {
				parent[m] = n.Iface
			}
		}
	}
	var out []FoundInterface
	for _, n := range nifs {
		fi := FoundInterface{Name: n.Iface, Kind: n.Type, Parent: parent[n.Iface]}
		if vid, raw := nodeVLAN(n); vid > 0 {
			fi.VLANs, fi.VLANsKnown = []FoundPortVLAN{{VLAN: vid, Mode: "tagged"}}, true
			if raw != "" {
				fi.Parent = raw
			}
		}
		for _, cidr := range []string{n.CIDR, n.CIDR6} {
			if cidr == "" {
				continue
			}
			if a, plen, err := ipaddr.Parse(cidr); err == nil {
				fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: max(plen, 0)})
			}
		}
		if n.CIDR == "" && n.Address != "" {
			if a, _, err := ipaddr.Parse(n.Address); err == nil {
				fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: maskLen(n.Netmask)})
			}
		}
		if n.CIDR6 == "" && n.Address6 != "" {
			if a, _, err := ipaddr.Parse(n.Address6); err == nil {
				fi.IPs = append(fi.IPs, FoundIP{Addr: a})
			}
		}
		out = append(out, fi)
	}
	markPrimary(out)
	return out
}

// nodeVLAN ricava VLAN e scheda di un'interfaccia VLAN di un nodo.
func nodeVLAN(n pveNodeIface) (int, string) {
	if n.Type != "vlan" && !strings.Contains(n.Iface, ".") {
		return 0, ""
	}
	vid := 0
	switch v := n.VlanID.(type) {
	case float64:
		vid = int(v)
	case string:
		vid, _ = strconv.Atoi(v)
	}
	raw := n.VlanRawDevice
	if base, suffix, ok := strings.Cut(n.Iface, "."); ok {
		if vid == 0 {
			vid, _ = strconv.Atoi(suffix)
		}
		if raw == "" {
			raw = base
		}
	}
	if vid < 1 || vid > 4094 {
		return 0, ""
	}
	return vid, raw
}

// pveVLANs interpreta tag=N (VLAN non taggata vista dalla VM: access) e
// trunks=10;20;30-40 (VLAN taggate verso la VM).
func pveVLANs(key, val string) []FoundPortVLAN {
	if key == "tag" {
		if n, err := strconv.Atoi(val); err == nil && n >= 1 && n <= 4094 {
			return []FoundPortVLAN{{VLAN: n, Mode: "access"}}
		}
		return nil
	}
	vlans, err := parseVLANRange(strings.ReplaceAll(val, ";", ","), nil)
	if err != nil {
		return nil
	}
	out := make([]FoundPortVLAN, 0, len(vlans))
	for _, v := range vlans {
		out = append(out, FoundPortVLAN{VLAN: v, Mode: "tagged"})
	}
	return out
}

func maskLen(m string) int {
	ip := net.ParseIP(m).To4()
	if ip == nil {
		if n, err := strconv.Atoi(m); err == nil {
			return n
		}
		return 0
	}
	ones, _ := net.IPMask(ip).Size()
	return ones
}

// lxcConfigNICs legge le schede netN di un container ("name=eth0,hwaddr=..,ip=..").
func lxcConfigNICs(cfg map[string]any) []FoundInterface {
	var out []FoundInterface
	for i := 0; i < 32; i++ {
		s, ok := cfg[fmt.Sprintf("net%d", i)].(string)
		if !ok {
			continue
		}
		fi := FoundInterface{Name: fmt.Sprintf("net%d", i), Kind: "virtual", VLANsKnown: true}
		for _, part := range strings.Split(s, ",") {
			k, v, _ := strings.Cut(part, "=")
			switch k {
			case "tag", "trunks":
				fi.VLANs = append(fi.VLANs, pveVLANs(k, v)...)
			case "name":
				fi.Name = v
			case "hwaddr":
				fi.MAC = strings.ToLower(v)
			case "ip", "ip6":
				if v == "dhcp" || v == "auto" || v == "manual" {
					continue
				}
				if a, plen, err := ipaddr.Parse(v); err == nil {
					fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: max(plen, 0)})
				}
			}
		}
		out = append(out, fi)
	}
	return out
}

// ParseLXCInterfaces interpreta /lxc/{id}/interfaces, sia nel formato con
// "ip-addresses" sia in quello con inet/inet6. Restituisce tutti gli indirizzi.
func ParseLXCInterfaces(raw json.RawMessage) ([]FoundInterface, error) {
	var in []struct {
		Name   string `json:"name"`
		HWAddr string `json:"hwaddr"`
		Inet   string `json:"inet"`
		Inet6  string `json:"inet6"`
		IPs    []struct {
			Addr   string `json:"ip-address"`
			Prefix int    `json:"prefix"`
		} `json:"ip-addresses"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	var out []FoundInterface
	for _, i := range in {
		if i.Name == "lo" {
			continue
		}
		fi := FoundInterface{Name: i.Name, MAC: strings.ToLower(i.HWAddr), Kind: "virtual"}
		seen := map[string]bool{}
		addIP := func(s string, plen int) {
			a, p, err := ipaddr.Parse(s)
			if err != nil || a.Scope == ipaddr.ScopeLoopback || seen[a.String()] {
				return
			}
			if plen == 0 && p > 0 {
				plen = p
			}
			seen[a.String()] = true
			fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: plen})
		}
		for _, ip := range i.IPs {
			addIP(ip.Addr, ip.Prefix)
		}
		for _, s := range strings.Fields(strings.ReplaceAll(i.Inet+" "+i.Inet6, ",", " ")) {
			addIP(s, 0)
		}
		out = append(out, fi)
	}
	markPrimary(out)
	return out, nil
}

// markPrimary segna come primario il primo indirizzo non link-local.
func markPrimary(ifs []FoundInterface) {
	for i := range ifs {
		for j := range ifs[i].IPs {
			if ifs[i].IPs[j].Addr.Scope != ipaddr.ScopeLinkLocal {
				ifs[i].IPs[j].Primary = true
				return
			}
		}
	}
}

// ParseGuestAgentInterfaces interpreta la risposta di network-get-interfaces
// e restituisce TUTTI gli indirizzi di ogni interfaccia (IPv4, IPv6,
// link-local compresi). Il loopback viene escluso.
func ParseGuestAgentInterfaces(raw json.RawMessage) ([]FoundInterface, error) {
	var in []struct {
		Name string `json:"name"`
		MAC  string `json:"hardware-address"`
		IPs  []struct {
			Addr   string `json:"ip-address"`
			Type   string `json:"ip-address-type"`
			Prefix int    `json:"prefix"`
		} `json:"ip-addresses"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	var out []FoundInterface
	for _, i := range in {
		if i.Name == "lo" || i.MAC == "00:00:00:00:00:00" {
			continue
		}
		fi := FoundInterface{Name: i.Name, MAC: strings.ToLower(i.MAC), Kind: "virtual"}
		for _, ip := range i.IPs {
			a, _, err := ipaddr.Parse(ip.Addr)
			if err != nil || a.Scope == ipaddr.ScopeLoopback {
				continue
			}
			fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: ip.Prefix})
		}
		out = append(out, fi)
	}
	// Il primo indirizzo non link-local è il "primario" esposto; gli altri
	// restano tutti registrati.
	markPrimary(out)
	return out, nil
}

// smbiosUUID estrae l'UUID SMBIOS dalla configurazione ("uuid=...,...").
func smbiosUUID(cfg map[string]any) string {
	s, _ := cfg["smbios1"].(string)
	for _, part := range strings.Split(s, ",") {
		if v, ok := strings.CutPrefix(part, "uuid="); ok {
			return strings.ToLower(v)
		}
	}
	return ""
}

// configNICs legge le schede netN dalla configurazione (MAC e bridge),
// utili anche a VM spente o senza guest agent.
func configNICs(cfg map[string]any) []FoundInterface {
	var out []FoundInterface
	for i := 0; i < 32; i++ {
		s, ok := cfg[fmt.Sprintf("net%d", i)].(string)
		if !ok {
			continue
		}
		fi := FoundInterface{Name: fmt.Sprintf("net%d", i), Kind: "virtual", VLANsKnown: true}
		for _, part := range strings.Split(s, ",") {
			k, v, _ := strings.Cut(part, "=")
			switch k {
			case "virtio", "e1000", "e1000e", "rtl8139", "vmxnet3":
				fi.MAC = strings.ToLower(v)
			case "tag", "trunks":
				fi.VLANs = append(fi.VLANs, pveVLANs(k, v)...)
			}
		}
		out = append(out, fi)
	}
	return out
}

// mergeNICs unisce le schede della configurazione con quelle del guest
// agent usando il MAC; quelle dell'agent portano nome e indirizzi.
// Una scheda dell'agent senza nome prende quello della configurazione.
func mergeNICs(cfg, agent []FoundInterface) []FoundInterface {
	byMAC := map[string]bool{}
	cfgName := map[string]string{}
	for _, c := range cfg {
		if c.MAC != "" {
			cfgName[c.MAC] = c.Name
		}
	}
	for _, a := range agent {
		byMAC[a.MAC] = true
	}
	out := append([]FoundInterface{}, agent...)
	cfgByMAC := map[string]FoundInterface{}
	for _, c := range cfg {
		if c.MAC != "" {
			cfgByMAC[c.MAC] = c
		}
	}
	for i := range out {
		c, ok := cfgByMAC[out[i].MAC]
		if out[i].Name == "" {
			out[i].Name = cfgName[out[i].MAC]
		}
		// Le VLAN stanno nella configurazione dell'hypervisor, non nel guest.
		if ok && !out[i].VLANsKnown && c.VLANsKnown {
			out[i].VLANs, out[i].VLANsKnown = c.VLANs, true
		}
	}
	for _, c := range cfg {
		if c.MAC != "" && !byMAC[c.MAC] {
			out = append(out, c)
		}
	}
	return out
}
