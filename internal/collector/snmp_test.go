package collector

import (
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

// fakeSNMP risponde da una tabella OID -> valore.
type fakeSNMP map[string]any

func (f fakeSNMP) Get(oids []string) (*gosnmp.SnmpPacket, error) {
	p := &gosnmp.SnmpPacket{}
	for _, o := range oids {
		if v, ok := f[o]; ok {
			p.Variables = append(p.Variables, gosnmp.SnmpPDU{Name: o, Value: v})
		}
	}
	return p, nil
}

func (f fakeSNMP) BulkWalkAll(root string) ([]gosnmp.SnmpPDU, error) {
	var out []gosnmp.SnmpPDU
	for o, v := range f {
		if strings.HasPrefix(o, root+".") {
			out = append(out, gosnmp.SnmpPDU{Name: o, Value: v})
		}
	}
	return out, nil
}

func mac(b ...byte) []byte { return b }

func switchFixture() fakeSNMP {
	f := fakeSNMP{
		oidSysName:  []byte("sw-core-01"),
		oidSysDescr: []byte("Cisco IOS Software, C9300\r\nTechnical Support"),
		// interfacce 1..4 più il loopback 99
		oidIfDescr + ".1": []byte("GigabitEthernet1/0/1"), oidIfName + ".1": []byte("Gi1/0/1"),
		oidIfDescr + ".2": []byte("GigabitEthernet1/0/2"), oidIfName + ".2": []byte("Gi1/0/2"),
		oidIfDescr + ".3": []byte("GigabitEthernet1/0/3"), oidIfName + ".3": []byte("Gi1/0/3"),
		oidIfDescr + ".4": []byte("Vlan10"), oidIfName + ".4": []byte("Vl10"),
		oidIfDescr + ".99": []byte("Loopback0"), oidIfType + ".99": 24,
		oidIfPhys + ".1": mac(0, 0x11, 0x22, 0x33, 0x44, 0x01), oidIfOper + ".1": 1, oidIfOper + ".3": 2,
		// indirizzo di gestione su Vlan10
		oidIPAdIf + ".10.10.0.2": 4, oidIPAdMask + ".10.10.0.2": "255.255.255.0",
		// LLDP: porta locale 1 -> sw-acc-02 Gi0/48, chassis 00:aa:..., gestione 10.10.0.3
		oidLldpLocID + ".1":                 []byte("Gi1/0/1"),
		oidLldpRem + ".5.0.1.1":             mac(0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee),
		oidLldpRem + ".7.0.1.1":             []byte("Gi0/48"),
		oidLldpRem + ".9.0.1.1":             []byte("sw-acc-02"),
		oidLldpMan + ".0.1.1.1.4.10.10.0.3": 2,
		// bridge port -> ifIndex
		oidBasePort + ".1": 1, oidBasePort + ".2": 2, oidBasePort + ".3": 3,
		// FDB Q-BRIDGE: porta 1 (uplink: ignorata), porta 2 con un server, porta 3 con 10 MAC (hypervisor)
		oidQFdbPort + ".10.0.170.187.204.221.238": 1,
		oidQFdbPort + ".10.188.36.17.170.187.204": 2,
		// ARP del router
		oidARP + ".4.10.10.0.50": mac(0xbc, 0x24, 0x11, 0xaa, 0xbb, 0xcc),
		oidARP + ".4.10.10.0.51": mac(0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
	}
	// VLAN: porta 1 trunk (1 nativa, 10 e 20 taggate), porta 2 access 10, porta 3 senza VLAN
	f[oidVlanName+".1"] = []byte("default")
	f[oidVlanName+".10"] = []byte("servizi")
	f[oidVlanName+".20"] = []byte("ceph")
	f[oidVlanEgress+".1"] = []byte{0x80}
	f[oidVlanUntagged+".1"] = []byte{0x80}
	f[oidVlanEgress+".10"] = []byte{0xC0}
	f[oidVlanUntagged+".10"] = []byte{0x40}
	f[oidVlanEgress+".20"] = []byte{0x80}
	f[oidVlanUntagged+".20"] = []byte{0x00}
	f[oidPvid+".1"] = 1
	f[oidPvid+".2"] = 10
	for i := 0; i < 10; i++ {
		f[oidQFdbPort+".10.2.0.0.0.0."+string(rune('0'+i))] = 3
	}
	return f
}

func TestPollDevice(t *testing.T) {
	p, err := pollDevice(switchFixture(), "snmp:core/10.10.0.2", 8, true)
	if err != nil {
		t.Fatal(err)
	}
	a := p.asset
	if a.Name != "sw-core-01" || a.OSName != "Cisco IOS Software, C9300" || a.Kind != "netdev" {
		t.Errorf("apparato: %+v", a)
	}
	if len(a.Interfaces) != 4 {
		t.Fatalf("attese 4 interfacce (loopback escluso), %d", len(a.Interfaces))
	}
	var vlan10 *FoundInterface
	for i := range a.Interfaces {
		if a.Interfaces[i].Name == "Vl10" {
			vlan10 = &a.Interfaces[i]
		}
		if a.Interfaces[i].Name == "Gi1/0/3" && a.Interfaces[i].Kind != "port-down" {
			t.Error("porta down non marcata")
		}
	}
	if vlan10 == nil || len(vlan10.IPs) != 1 || vlan10.IPs[0].PrefixLen != 24 || !vlan10.IPs[0].Primary {
		t.Errorf("IP di gestione: %+v", vlan10)
	}
	var lldp, fdb int
	for _, l := range p.links {
		switch l.Method {
		case "lldp":
			lldp++
			if l.LocalPort != "Gi1/0/1" || l.RemoteName != "sw-acc-02" || l.RemotePort != "Gi0/48" ||
				l.RemoteMAC != "00:aa:bb:cc:dd:ee" || l.RemoteIP != "10.10.0.3" {
				t.Errorf("LLDP: %+v", l)
			}
		case "fdb":
			fdb++
			if l.LocalPort != "Gi1/0/2" || l.RemoteMAC != "bc:24:11:aa:bb:cc" || l.VLAN != 10 {
				t.Errorf("FDB: %+v", l)
			}
		}
	}
	if lldp != 1 || fdb != 1 {
		t.Errorf("attesi 1 LLDP e 1 FDB (uplink e porta affollata esclusi), %d e %d", lldp, fdb)
	}
	if len(p.arp) != 1 || p.arp[0].IP.String() != "10.10.0.50" {
		t.Errorf("ARP (broadcast escluso): %+v", p.arp)
	}
}

func TestSNMPVLANs(t *testing.T) {
	p, err := pollDevice(switchFixture(), "snmp:core/10.10.0.2", 8, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.asset.VLANs) != 3 || p.asset.VLANs[1].Name != "servizi" || !p.asset.VLANsKnown {
		t.Errorf("VLAN: %+v", p.asset.VLANs)
	}
	got := map[string]map[int]string{}
	for _, fi := range p.asset.Interfaces {
		if fi.VLANsKnown {
			got[fi.Name] = map[int]string{}
			for _, v := range fi.VLANs {
				got[fi.Name][v.VLAN] = v.Mode
			}
		}
	}
	if m := got["Gi1/0/1"]; len(m) != 3 || m[1] != "native" || m[10] != "tagged" || m[20] != "tagged" {
		t.Errorf("trunk: %v", m)
	}
	if m := got["Gi1/0/2"]; len(m) != 1 || m[10] != "access" {
		t.Errorf("access: %v", m)
	}
	if m, ok := got["Gi1/0/3"]; !ok || len(m) != 0 {
		t.Errorf("porta senza VLAN: %v %v", m, ok)
	}
	if _, ok := got["Vl10"]; ok {
		t.Error("una SVI non è una porta bridge")
	}
}

func TestPortList(t *testing.T) {
	if p := portList([]byte{0xA0, 0x01}); len(p) != 3 || p[0] != 1 || p[1] != 3 || p[2] != 16 {
		t.Errorf("PortList: %v", p)
	}
}

func TestCDP(t *testing.T) {
	f := fakeSNMP{
		oidSysName:             []byte("r1"),
		oidIfDescr + ".5":      []byte("Gi0/5"),
		oidCdpCache + ".4.5.1": []byte{10, 10, 0, 9},
		oidCdpCache + ".6.5.1": []byte("sw-old.cnr.local"),
		oidCdpCache + ".7.5.1": []byte("FastEthernet0/24"),
	}
	p, err := pollDevice(f, "snmp:x/r1", 8, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.links) != 1 || p.links[0].RemoteIP != "10.10.0.9" || p.links[0].RemotePort != "FastEthernet0/24" || p.links[0].LocalPort != "Gi0/5" {
		t.Errorf("CDP: %+v", p.links)
	}
}

func TestMACFromOID(t *testing.T) {
	if m := macFromOID(strings.Split("188.36.17.170.187.204", ".")); m != "bc:24:11:aa:bb:cc" {
		t.Errorf("MAC: %s", m)
	}
	for _, bad := range []string{"1.2.3", "1.2.3.4.5.256", "a.b.c.d.e.f"} {
		if macFromOID(strings.Split(bad, ".")) != "" {
			t.Errorf("MAC non valido accettato: %s", bad)
		}
	}
}
