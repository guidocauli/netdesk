package store

import (
	"context"
	"testing"

	"netdesk/internal/collector"
)

func swAsset(t *testing.T, ref, name, mgmt string, ports ...string) collector.FoundAsset {
	a := collector.FoundAsset{Ref: ref, Kind: "netdev", Name: name}
	for _, p := range ports {
		a.Interfaces = append(a.Interfaces, collector.FoundInterface{Name: p, Kind: "port"})
	}
	a.Interfaces = append(a.Interfaces, collector.FoundInterface{Name: "Vl10",
		IPs: []collector.FoundIP{{Addr: mustAddr(t, mgmt), PrefixLen: 24, Primary: true}}})
	return a
}

func TestL2Links(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		vmAsset(t, "142", "galaxy01", "", "bc:24:11:aa:bb:cc", "10.10.5.20"),
	}})
	core := swAsset(t, "snmp:lab/10.10.0.2", "sw-core-01", "10.10.0.2", "Gi1/0/1", "Gi1/0/2")
	acc := swAsset(t, "snmp:lab/10.10.0.3", "sw-acc-02", "10.10.0.3", "Gi0/48")
	links := []collector.FoundLink{
		{LocalRef: core.Ref, LocalPort: "Gi1/0/1", RemoteName: "sw-acc-02.cnr.local(FOC1234X)", RemotePort: "Gi0/48", Method: "cdp"},
		{LocalRef: core.Ref, LocalPort: "Gi1/0/2", RemoteMAC: "bc:24:11:aa:bb:cc", Method: "fdb", VLAN: 10},
		{LocalRef: core.Ref, LocalPort: "Gi1/0/2", RemoteMAC: "00:de:ad:be:ef:00", Method: "fdb", VLAN: 10},
		{LocalRef: acc.Ref, LocalPort: "Gi0/48", RemoteIP: "10.10.0.2", RemotePort: "Gi1/0/1", Method: "lldp"},
		{LocalRef: acc.Ref, LocalPort: "Gi0/1", RemoteMAC: "bc:24:11:aa:bb:cc", Method: "fdb"}, // porta locale sconosciuta
	}
	res := &collector.Result{Assets: []collector.FoundAsset{core, acc}, Links: links,
		PolledRefs: []string{core.Ref, acc.Ref},
		Bindings: []collector.FoundBinding{
			{IP: mustAddr(t, "10.10.5.20"), MAC: "bc:24:11:aa:bb:cc"},
			{IP: mustAddr(t, "10.10.5.88"), MAC: "00:1b:21:00:00:88"},
		}}
	st := ingest(t, s, "snmp", res)
	if st.LinksNew != 3 || st.LinksUnresolved != 2 || st.Bindings != 2 || st.Provisional != 1 || st.Attached != 1 {
		t.Errorf("prima lettura: %+v", st)
	}

	var remote string
	err := s.DB.QueryRowContext(ctx, s.q(`SELECT ra.display_name FROM link_l2 l
		JOIN interface li ON li.id = l.local_interface_id JOIN interface ri ON ri.id = l.remote_interface_id
		JOIN asset ra ON ra.id = ri.asset_id WHERE li.name = ? AND l.method = ?`), "Gi1/0/2", "fdb").Scan(&remote)
	if err != nil || remote != "galaxy01" {
		t.Errorf("FDB verso galaxy01: %q %v", remote, err)
	}

	lr, err := s.ListLinks(ctx, "")
	if err != nil || len(lr) != 3 {
		t.Errorf("ListLinks: %d %v", len(lr), err)
	}
	if lr, _ := s.ListLinks(ctx, "fdb"); len(lr) != 1 || lr[0].VLAN != 10 || lr[0].RemoteAsset != "galaxy01" {
		t.Errorf("ListLinks fdb: %+v", lr)
	}

	// Seconda lettura: il MAC di galaxy01 non è più sulla porta.
	res.Links = links[:1]
	res.Links = append(res.Links, links[3])
	res.Bindings = nil
	st = ingest(t, s, "snmp", res)
	if st.LinksNew != 0 || st.LinksSeen != 2 || st.LinksRemoved != 1 {
		t.Errorf("seconda lettura: %+v", st)
	}
}

func TestNeighborName(t *testing.T) {
	for in, want := range map[string]string{
		"SW-ACC-02.cnr.local(FOC1234X)": "sw-acc-02.cnr.local",
		"sw01.":                         "sw01",
		" r1 ":                          "r1",
	} {
		if got := neighborName(in); got != want {
			t.Errorf("%q -> %q, atteso %q", in, got, want)
		}
	}
}

func TestBindingsUnknownIgnore(t *testing.T) {
	s := openTest(t)
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		vmAsset(t, "142", "galaxy01", "", "bc:24:11:aa:bb:cc", "10.10.5.20"),
	}})
	st := ingest(t, s, "dhcp", &collector.Result{BindingsUnknownIgnore: true, Bindings: []collector.FoundBinding{
		{IP: mustAddr(t, "10.10.5.20"), MAC: "bc:24:11:aa:bb:cc"},
		{IP: mustAddr(t, "10.10.50.7"), MAC: "00:1b:21:00:00:07", Hostname: "laptop"},
	}})
	if st.Bindings != 1 || st.Provisional != 0 || st.Attached != 1 {
		t.Errorf("con unknown=ignore il client sconosciuto va saltato: %+v", st)
	}
	st = ingest(t, s, "dhcp", &collector.Result{Bindings: []collector.FoundBinding{
		{IP: mustAddr(t, "10.10.50.7"), MAC: "00:1b:21:00:00:07", Hostname: "laptop"},
	}})
	var name string
	s.DB.QueryRowContext(context.Background(), s.q(`SELECT display_name FROM asset WHERE status = ?`), "provisional").Scan(&name)
	if st.Provisional != 1 || name != "laptop" {
		t.Errorf("senza ignore: provvisorio con il nome del lease, %+v %q", st, name)
	}
}
