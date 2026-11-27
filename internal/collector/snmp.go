// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// SNMP interroga switch e router: sistema, interfacce, indirizzi, vicini
// LLDP e CDP, tabella MAC (FDB) e tabella ARP. È la base della mappa L2.
//
// Target: uno o più apparati (IP o nome) separati da virgole o spazi.
// Credenziale: v2c con Secret = community; v3 con Username = utente,
// Secret = password di autenticazione, Extra["auth_proto"] (SHA, SHA256,
// SHA512; predefinito SHA256), Extra["priv_proto"] (AES, AES256; predefinito
// AES) ed Extra["priv_secret"] (se assente: authNoPriv).
// Opzioni: port (161), timeout_s (5), fdb_max_macs (8: le porte con più MAC
// sono uplink o hypervisor e non generano collegamenti FDB), arp ("false"
// per ignorare la tabella ARP), arp_unknown ("ignore" per non creare asset
// provvisori dagli IP sconosciuti).
type SNMP struct{}

func init() { Register(SNMP{}) }

func (SNMP) Kind() string { return "snmp" }

// snmpWalker è il sottoinsieme di gosnmp usato (sostituibile nei test).
type snmpWalker interface {
	Get(oids []string) (*gosnmp.SnmpPacket, error)
	BulkWalkAll(root string) ([]gosnmp.SnmpPDU, error)
}

const (
	oidSysDescr  = ".1.3.6.1.2.1.1.1.0"
	oidSysName   = ".1.3.6.1.2.1.1.5.0"
	oidIfDescr   = ".1.3.6.1.2.1.2.2.1.2"
	oidIfType    = ".1.3.6.1.2.1.2.2.1.3"
	oidIfPhys    = ".1.3.6.1.2.1.2.2.1.6"
	oidIfOper    = ".1.3.6.1.2.1.2.2.1.8"
	oidIfName    = ".1.3.6.1.2.1.31.1.1.1.1"
	oidIPAdIf    = ".1.3.6.1.2.1.4.20.1.2"
	oidIPAdMask  = ".1.3.6.1.2.1.4.20.1.3"
	oidARP       = ".1.3.6.1.2.1.4.22.1.2"
	oidLldpLocID = ".1.0.8802.1.1.2.1.3.7.1.3"
	oidLldpRem   = ".1.0.8802.1.1.2.1.4.1.1"
	oidLldpMan   = ".1.0.8802.1.1.2.1.4.2.1.3"
	oidCdpCache  = ".1.3.6.1.4.1.9.9.23.1.2.1.1"
	oidBasePort  = ".1.3.6.1.2.1.17.1.4.1.2"
	oidFdbPort   = ".1.3.6.1.2.1.17.4.3.1.2"
	oidQFdbPort  = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	// Q-BRIDGE-MIB: VLAN statiche (nome, porte membro, porte non taggate) e PVID.
	oidVlanName     = ".1.3.6.1.2.1.17.7.1.4.3.1.1"
	oidVlanEgress   = ".1.3.6.1.2.1.17.7.1.4.3.1.2"
	oidVlanUntagged = ".1.3.6.1.2.1.17.7.1.4.3.1.4"
	oidPvid         = ".1.3.6.1.2.1.17.7.1.4.5.1.1"
)

var dialSNMP = func(target string, src Source, cred *creds.Entry) (snmpWalker, func(), error) {
	if cred == nil || cred.Secret == "" {
		return nil, nil, errors.New("snmp: serve una credenziale (community v2c o utente v3)")
	}
	port := uint16(161)
	if p := src.Options["port"]; p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, nil, fmt.Errorf("snmp: porta non valida %q", p)
		}
		port = uint16(n)
	}
	timeout := 5 * time.Second
	if t := src.Options["timeout_s"]; t != "" {
		n, err := strconv.Atoi(t)
		if err != nil || n < 1 || n > 120 {
			return nil, nil, fmt.Errorf("snmp: timeout_s non valido %q", t)
		}
		timeout = time.Duration(n) * time.Second
	}
	g := &gosnmp.GoSNMP{Target: target, Port: port, Timeout: timeout, Retries: 2, MaxRepetitions: 25}
	if cred.Username == "" {
		g.Version, g.Community = gosnmp.Version2c, cred.Secret
	} else {
		g.Version, g.SecurityModel = gosnmp.Version3, gosnmp.UserSecurityModel
		usm := &gosnmp.UsmSecurityParameters{UserName: cred.Username, AuthenticationPassphrase: cred.Secret}
		switch strings.ToUpper(cred.Extra["auth_proto"]) {
		case "SHA":
			usm.AuthenticationProtocol = gosnmp.SHA
		case "", "SHA256":
			usm.AuthenticationProtocol = gosnmp.SHA256
		case "SHA512":
			usm.AuthenticationProtocol = gosnmp.SHA512
		default:
			return nil, nil, fmt.Errorf("snmp: auth_proto non supportato %q (SHA, SHA256, SHA512)", cred.Extra["auth_proto"])
		}
		g.MsgFlags = gosnmp.AuthNoPriv
		if ps := cred.Extra["priv_secret"]; ps != "" {
			g.MsgFlags = gosnmp.AuthPriv
			usm.PrivacyPassphrase = ps
			switch strings.ToUpper(cred.Extra["priv_proto"]) {
			case "", "AES":
				usm.PrivacyProtocol = gosnmp.AES
			case "AES256":
				usm.PrivacyProtocol = gosnmp.AES256
			default:
				return nil, nil, fmt.Errorf("snmp: priv_proto non supportato %q (AES, AES256)", cred.Extra["priv_proto"])
			}
		}
		g.SecurityParameters = usm
	}
	if err := g.Connect(); err != nil {
		return nil, nil, err
	}
	return g, func() { g.Conn.Close() }, nil
}

// Collect interroga ogni apparato; un apparato irraggiungibile diventa un avviso.
func (SNMP) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	targets := strings.FieldsFunc(src.Target, func(r rune) bool { return r == ',' || r == ' ' })
	if len(targets) == 0 {
		return nil, errors.New("snmp: nessun apparato in target")
	}
	maxMACs := 8
	if v := src.Options["fdb_max_macs"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("snmp: fdb_max_macs non valido %q", v)
		}
		maxMACs = n
	}
	res := &Result{BindingsUnknownIgnore: src.Options["arp_unknown"] == "ignore"}
	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		w, closeFn, err := dialSNMP(t, src, cred)
		if err != nil {
			if strings.HasPrefix(err.Error(), "snmp:") {
				return nil, err // errore di configurazione: vale per tutti
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", t, err))
			continue
		}
		dev, err := pollDevice(w, "snmp:"+src.Name+"/"+t, maxMACs, src.Options["arp"] != "false")
		closeFn()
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
		return nil, fmt.Errorf("snmp: nessun apparato raggiungibile: %s", strings.Join(res.Warnings, "; "))
	}
	return res, nil
}

type polled struct {
	asset    FoundAsset
	links    []FoundLink
	arp      []FoundBinding
	warnings []string
}

// walkMap legge una colonna e la indicizza per suffisso dell'OID.
func walkMap(w snmpWalker, root string) (map[string]gosnmp.SnmpPDU, error) {
	pdus, err := w.BulkWalkAll(root)
	if err != nil {
		return nil, err
	}
	out := make(map[string]gosnmp.SnmpPDU, len(pdus))
	for _, p := range pdus {
		out[strings.TrimPrefix(strings.TrimPrefix(p.Name, root), ".")] = p
	}
	return out, nil
}

func pduString(p gosnmp.SnmpPDU) string {
	switch v := p.Value.(type) {
	case []byte:
		return string(v)
	case string:
		return v
	}
	return fmt.Sprint(gosnmp.ToBigInt(p.Value))
}

func pduInt(p gosnmp.SnmpPDU) int { return int(gosnmp.ToBigInt(p.Value).Int64()) }

func pduMAC(p gosnmp.SnmpPDU) string {
	if b, ok := p.Value.([]byte); ok && len(b) == 6 {
		return net.HardwareAddr(b).String()
	}
	return ""
}

func pollDevice(w snmpWalker, ref string, maxMACs int, withARP bool) (*polled, error) {
	sys, err := w.Get([]string{oidSysName, oidSysDescr})
	if err != nil {
		return nil, err
	}
	name, descr := "", ""
	for _, v := range sys.Variables {
		switch v.Name {
		case oidSysName:
			name = pduString(v)
		case oidSysDescr:
			descr = pduString(v)
		}
	}
	if name == "" { // senza sysName si usa l'indirizzo interrogato
		name = ref[strings.LastIndex(ref, "/")+1:]
	}
	if i := strings.IndexAny(descr, "\r\n"); i >= 0 {
		descr = descr[:i]
	}
	p := &polled{asset: FoundAsset{Ref: ref, Kind: "netdev", Name: name, OSName: descr}}

	// Interfacce: ifName se presente, altrimenti ifDescr.
	descrs, err := walkMap(w, oidIfDescr)
	if err != nil {
		return nil, fmt.Errorf("ifTable: %w", err)
	}
	names, _ := walkMap(w, oidIfName)
	phys, _ := walkMap(w, oidIfPhys)
	types, _ := walkMap(w, oidIfType)
	opers, _ := walkMap(w, oidIfOper)
	ifName := map[string]string{} // ifIndex -> nome
	byIndex := map[string]int{}   // ifIndex -> posizione in Interfaces
	for idx, d := range descrs {
		n := pduString(d)
		if nn, ok := names[idx]; ok && pduString(nn) != "" {
			n = pduString(nn)
		}
		if t, ok := types[idx]; ok && pduInt(t) == 24 { // softwareLoopback
			continue
		}
		fi := FoundInterface{Name: n, MAC: pduMAC(phys[idx]), Kind: "port"}
		if o, ok := opers[idx]; ok && pduInt(o) != 1 {
			fi.Kind = "port-down"
		}
		ifName[idx] = n
		byIndex[idx] = len(p.asset.Interfaces)
		p.asset.Interfaces = append(p.asset.Interfaces, fi)
	}

	// Indirizzi IPv4 dell'apparato.
	ipIf, _ := walkMap(w, oidIPAdIf)
	masks, _ := walkMap(w, oidIPAdMask)
	for ip, pdu := range ipIf {
		a, _, err := ipaddr.Parse(ip)
		if err != nil || a.Scope == ipaddr.ScopeLoopback {
			continue
		}
		plen := 0
		if m, ok := masks[ip]; ok {
			if mm := net.ParseIP(pduString(m)); mm != nil {
				plen, _ = net.IPMask(mm.To4()).Size()
			}
		}
		if pos, ok := byIndex[strconv.Itoa(pduInt(pdu))]; ok {
			p.asset.Interfaces[pos].IPs = append(p.asset.Interfaces[pos].IPs, FoundIP{Addr: a, PrefixLen: plen})
		}
	}
	markPrimary(p.asset.Interfaces)
	snmpVLANs(w, &p.asset, byIndex)

	uplinks := map[string]bool{} // porte con un vicino LLDP/CDP
	p.links = append(p.links, lldpLinks(w, ref, ifName, uplinks)...)
	p.links = append(p.links, cdpLinks(w, ref, ifName, uplinks)...)
	fdb, err := fdbLinks(w, ref, ifName, uplinks, maxMACs)
	if err != nil {
		p.warnings = append(p.warnings, fmt.Sprintf("%s: FDB non leggibile: %v", name, err))
	}
	p.links = append(p.links, fdb...)

	if withARP {
		arp, _ := walkMap(w, oidARP)
		for idx, pdu := range arp {
			parts := strings.SplitN(idx, ".", 2) // ifIndex.a.b.c.d
			if len(parts) != 2 {
				continue
			}
			a, _, err := ipaddr.Parse(parts[1])
			mac := pduMAC(pdu)
			if err != nil || mac == "" || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
				continue
			}
			p.arp = append(p.arp, FoundBinding{IP: a, MAC: mac})
		}
	}
	return p, nil
}

// lldpLinks legge lldpRemTable (indice timeMark.localPortNum.remIndex).
func lldpLinks(w snmpWalker, ref string, ifName map[string]string, uplinks map[string]bool) []FoundLink {
	rem, err := walkMap(w, oidLldpRem)
	if err != nil || len(rem) == 0 {
		return nil
	}
	locID, _ := walkMap(w, oidLldpLocID)
	man, _ := walkMap(w, oidLldpMan)
	type key struct{ port, idx string }
	type raw struct {
		chassisSub, portSub int
		chassis, port       gosnmp.SnmpPDU
		portDesc, sysName   string
	}
	raws := map[key]*raw{}
	for suffix, pdu := range rem {
		// colonna.timeMark.localPortNum.remIndex
		parts := strings.Split(suffix, ".")
		if len(parts) != 4 {
			continue
		}
		k := key{parts[2], parts[3]}
		r := raws[k]
		if r == nil {
			r = &raw{}
			raws[k] = r
		}
		switch parts[0] {
		case "4": // lldpRemChassisIdSubtype
			r.chassisSub = pduInt(pdu)
		case "5": // lldpRemChassisId
			r.chassis = pdu
		case "6": // lldpRemPortIdSubtype
			r.portSub = pduInt(pdu)
		case "7": // lldpRemPortId
			r.port = pdu
		case "8": // lldpRemPortDesc
			r.portDesc = pduString(pdu)
		case "9": // lldpRemSysName
			r.sysName = pduString(pdu)
		}
	}
	neighbors := map[key]*FoundLink{}
	for k, r := range raws {
		l := &FoundLink{LocalRef: ref, Method: "lldp", LocalPort: lldpLocalPort(k.port, locID, ifName), RemoteName: r.sysName}
		// Il sottotipo dice come leggere il valore: 4 = MAC per il chassis,
		// 3 = MAC per la porta. Un nome di 6 caratteri non è un MAC.
		if r.chassisSub == 4 || r.chassisSub == 0 && pduMAC(r.chassis) != "" && r.chassis.Value != nil {
			l.RemoteMAC = pduMAC(r.chassis)
		}
		switch {
		case r.portSub == 3:
			l.RemotePort = pduMAC(r.port)
		case r.port.Value != nil:
			l.RemotePort = pduString(r.port)
		}
		if r.portSub == 7 && r.portDesc != "" || l.RemotePort == "" {
			l.RemotePort = r.portDesc // "local": identificativo interno, la descrizione è più utile
		}
		neighbors[k] = l
	}
	// Indirizzo di gestione: indice timeMark.port.remIndex.subtype.len.addr...
	for suffix := range man {
		parts := strings.Split(suffix, ".")
		if len(parts) < 9 || parts[3] != "1" || parts[4] != "4" { // solo IPv4
			continue
		}
		if l := neighbors[key{parts[1], parts[2]}]; l != nil {
			l.RemoteIP = strings.Join(parts[5:9], ".")
		}
	}
	var out []FoundLink
	for _, l := range neighbors {
		if l.LocalPort == "" {
			continue
		}
		uplinks[l.LocalPort] = true
		out = append(out, *l)
	}
	return out
}

// lldpLocalPort risolve il numero di porta LLDP nel nome dell'interfaccia:
// prima tramite lldpLocPortId (spesso il nome), poi come ifIndex.
func lldpLocalPort(port string, locID map[string]gosnmp.SnmpPDU, ifName map[string]string) string {
	if pdu, ok := locID[port]; ok {
		id := pduString(pdu)
		for _, n := range ifName {
			if n == id {
				return n
			}
		}
	}
	return ifName[port]
}

// cdpLinks legge cdpCacheTable (indice colonna.ifIndex.deviceIndex).
func cdpLinks(w snmpWalker, ref string, ifName map[string]string, uplinks map[string]bool) []FoundLink {
	cache, err := walkMap(w, oidCdpCache)
	if err != nil || len(cache) == 0 {
		return nil
	}
	links := map[string]*FoundLink{}
	for suffix, pdu := range cache {
		parts := strings.Split(suffix, ".")
		if len(parts) != 3 {
			continue
		}
		col, ifIdx := parts[0], parts[1]
		k := ifIdx + "." + parts[2]
		l := links[k]
		if l == nil {
			l = &FoundLink{LocalRef: ref, Method: "cdp", LocalPort: ifName[ifIdx]}
			links[k] = l
		}
		switch col {
		case "4": // cdpCacheAddress, 4 byte per IPv4
			if b, ok := pdu.Value.([]byte); ok && len(b) == 4 {
				l.RemoteIP = net.IP(b).String()
			}
		case "6": // cdpCacheDeviceId
			l.RemoteName = pduString(pdu)
		case "7": // cdpCacheDevicePort
			l.RemotePort = pduString(pdu)
		}
	}
	var out []FoundLink
	for _, l := range links {
		if l.LocalPort == "" {
			continue
		}
		uplinks[l.LocalPort] = true
		out = append(out, *l)
	}
	return out
}

// fdbLinks legge la tabella MAC (Q-BRIDGE con VLAN, altrimenti BRIDGE) e
// restituisce un collegamento per ogni MAC appreso su una porta di accesso:
// le porte con vicini LLDP/CDP o con più di maxMACs indirizzi vengono saltate.
func fdbLinks(w snmpWalker, ref string, ifName map[string]string, uplinks map[string]bool, maxMACs int) ([]FoundLink, error) {
	basePort, err := walkMap(w, oidBasePort)
	if err != nil {
		return nil, err
	}
	portIf := map[string]string{}
	for bp, pdu := range basePort {
		portIf[bp] = strconv.Itoa(pduInt(pdu))
	}
	type entry struct {
		mac  string
		vlan int
	}
	byPort := map[string][]entry{}
	q, _ := walkMap(w, oidQFdbPort)
	for suffix, pdu := range q { // fdbId.m1.m2.m3.m4.m5.m6
		parts := strings.Split(suffix, ".")
		if len(parts) != 7 {
			continue
		}
		vlan, _ := strconv.Atoi(parts[0])
		if mac := macFromOID(parts[1:]); mac != "" {
			bp := strconv.Itoa(pduInt(pdu))
			byPort[bp] = append(byPort[bp], entry{mac, vlan})
		}
	}
	if len(q) == 0 {
		plain, err := walkMap(w, oidFdbPort)
		if err != nil {
			return nil, err
		}
		for suffix, pdu := range plain { // m1.m2.m3.m4.m5.m6
			if mac := macFromOID(strings.Split(suffix, ".")); mac != "" {
				bp := strconv.Itoa(pduInt(pdu))
				byPort[bp] = append(byPort[bp], entry{mac, 0})
			}
		}
	}
	var out []FoundLink
	for bp, entries := range byPort {
		port := ifName[portIf[bp]]
		if port == "" || uplinks[port] || len(entries) > maxMACs {
			continue
		}
		for _, e := range entries {
			out = append(out, FoundLink{LocalRef: ref, LocalPort: port, RemoteMAC: e.mac, Method: "fdb", VLAN: e.vlan})
		}
	}
	return out, nil
}

func macFromOID(parts []string) string {
	if len(parts) != 6 {
		return ""
	}
	b := make([]byte, 6)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return ""
		}
		b[i] = byte(n)
	}
	return net.HardwareAddr(b).String()
}

// portList decodifica una PortList del Q-BRIDGE-MIB: un bit per porta bridge,
// il bit più alto del primo byte è la porta 1.
func portList(b []byte) []int {
	var out []int
	for i, x := range b {
		for j := 0; j < 8; j++ {
			if x&(0x80>>j) != 0 {
				out = append(out, i*8+j+1)
			}
		}
	}
	return out
}

// snmpVLANs legge le VLAN statiche e l'appartenenza delle porte. Una porta
// non taggata in una sola VLAN e membro solo di quella è "access"; altrimenti
// la VLAN non taggata (o il PVID) è "native" e le altre sono "tagged".
func snmpVLANs(w snmpWalker, a *FoundAsset, byIndex map[string]int) {
	names, err := walkMap(w, oidVlanName)
	if err != nil || len(names) == 0 {
		return // Q-BRIDGE-MIB non disponibile: nessuna informazione sulle VLAN
	}
	basePort, _ := walkMap(w, oidBasePort)
	portPos := map[int]int{} // porta bridge -> posizione in Interfaces
	for bp, pdu := range basePort {
		n, err := strconv.Atoi(bp)
		if err != nil {
			continue
		}
		if pos, ok := byIndex[strconv.Itoa(pduInt(pdu))]; ok {
			portPos[n] = pos
		}
	}
	egress, _ := walkMap(w, oidVlanEgress)
	untagged, _ := walkMap(w, oidVlanUntagged)
	pvids, _ := walkMap(w, oidPvid)

	a.VLANsKnown = true
	members := map[int]map[int]string{} // posizione -> VLAN -> modo provvisorio
	for idx, pdu := range names {
		vlan, err := strconv.Atoi(idx)
		if err != nil || vlan < 1 || vlan > 4094 {
			continue
		}
		a.VLANs = append(a.VLANs, FoundVLAN{ID: vlan, Name: pduString(pdu)})
		untag := map[int]bool{}
		if u, ok := untagged[idx].Value.([]byte); ok {
			for _, p := range portList(u) {
				untag[p] = true
			}
		}
		if e, ok := egress[idx].Value.([]byte); ok {
			for _, p := range portList(e) {
				pos, ok := portPos[p]
				if !ok {
					continue
				}
				if members[pos] == nil {
					members[pos] = map[int]string{}
				}
				mode := "tagged"
				if untag[p] {
					mode = "untagged"
				}
				members[pos][vlan] = mode
			}
		}
	}
	sort.Slice(a.VLANs, func(i, j int) bool { return a.VLANs[i].ID < a.VLANs[j].ID })
	pvidOf := map[int]int{}
	for bp, pdu := range pvids {
		if n, err := strconv.Atoi(bp); err == nil {
			if pos, ok := portPos[n]; ok {
				pvidOf[pos] = pduInt(pdu)
			}
		}
	}
	for _, pos := range portPos {
		fi := &a.Interfaces[pos]
		fi.VLANsKnown = true
		m := members[pos]
		vlans := make([]int, 0, len(m))
		for v := range m {
			vlans = append(vlans, v)
		}
		sort.Ints(vlans)
		if len(vlans) == 1 && m[vlans[0]] == "untagged" {
			fi.VLANs = append(fi.VLANs, FoundPortVLAN{VLAN: vlans[0], Mode: "access"})
			continue
		}
		for _, v := range vlans {
			mode := "tagged"
			if m[v] == "untagged" || pvidOf[pos] == v {
				mode = "native"
			}
			fi.VLANs = append(fi.VLANs, FoundPortVLAN{VLAN: v, Mode: mode})
		}
	}
}
