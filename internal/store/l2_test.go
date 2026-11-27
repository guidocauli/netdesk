package store

import (
	"context"
	"testing"

	"netdesk/internal/collector"
	"netdesk/internal/model"
)

func pv(mode string, vlans ...int) []collector.FoundPortVLAN {
	var out []collector.FoundPortVLAN
	for _, v := range vlans {
		out = append(out, collector.FoundPortVLAN{VLAN: v, Mode: mode})
	}
	return out
}

func leaf(t *testing.T, name, vtep, mlagDomain, mlagPeer string, native int, tagged []int, vnis ...collector.FoundVNI) collector.FoundAsset {
	a := collector.FoundAsset{Ref: "arista:dc/" + name, Kind: "netdev", Name: name, VLANsKnown: true, VNIsKnown: true, MLAGKnown: true,
		VLANs: []collector.FoundVLAN{{ID: 1, Name: "default"}, {ID: 10, Name: "servizi"}}, VNIs: vnis,
		Interfaces: []collector.FoundInterface{
			{Name: "Ethernet1", VLANsKnown: true, VLANs: append(pv("native", native), pv("tagged", tagged...)...)},
			{Name: "Ethernet2", Parent: "Port-Channel1", VLANsKnown: true, VLANs: pv("tagged", 10)},
			{Name: "Port-Channel1", VLANsKnown: true, VLANs: pv("tagged", 10)},
			{Name: "Loopback1", IPs: []collector.FoundIP{{Addr: mustAddr(t, vtep), PrefixLen: 32}}},
		}}
	if mlagDomain != "" {
		a.MLAG = &collector.FoundMLAG{DomainID: mlagDomain, PeerAddress: mlagPeer, PeerLink: "Port-Channel10"}
	}
	return a
}

func TestVLANVXLANMLAG(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	l1 := leaf(t, "leaf1", "10.0.250.1", "dom-A", "10.0.250.2", 1, []int{10, 20},
		collector.FoundVNI{VNI: 10010, VLAN: 10, SourceIP: "10.0.250.1", RemoteVTEPs: []string{"10.0.250.2"}},
		collector.FoundVNI{VNI: 10020, VLAN: 20, SourceIP: "10.0.250.1", RemoteVTEPs: []string{"10.0.250.2"}},
		collector.FoundVNI{VNI: 50001, VLAN: 1199, VRF: "PROD", SourceIP: "10.0.250.1", RemoteVTEPs: []string{"10.0.250.2"}})
	l2 := leaf(t, "leaf2", "10.0.250.2", "dom-B", "10.0.250.1", 99, []int{10, 30},
		collector.FoundVNI{VNI: 10010, VLAN: 10, SourceIP: "10.0.250.2", RemoteVTEPs: []string{"10.0.250.1"}})
	res := &collector.Result{
		Assets:     []collector.FoundAsset{l1, l2},
		PolledRefs: []string{l1.Ref, l2.Ref},
		Links: []collector.FoundLink{
			{LocalRef: l1.Ref, LocalPort: "Ethernet1", RemoteName: "leaf2", RemotePort: "Ethernet1", Method: "lldp"},
			{LocalRef: l2.Ref, LocalPort: "Ethernet1", RemoteName: "leaf1", RemotePort: "Ethernet1", Method: "lldp"},
		},
	}
	st := ingest(t, s, "arista", res)
	if st.VLANsNew != 4 || st.VNIsNew != 4 || st.VLANMembersNew != 10 {
		t.Errorf("prima lettura: %+v", st)
	}

	// Una VM in VLAN 10 e la rete della VLAN 10.
	vm := vmAsset(t, "142", "galaxy01", "", "bc:24:11:aa:bb:cc", "10.10.10.20")
	vm.Interfaces[0].VLANs, vm.Interfaces[0].VLANsKnown = pv("access", 10), true
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vm},
		Networks: []collector.FoundNetwork{{CIDR: "10.10.10.0/24", Name: "servizi", VLANID: 10}, {CIDR: "10.200.0.0/24", VNI: 100001}}})

	// Gerarchia.
	var parent string
	s.DB.QueryRowContext(ctx, s.q(`SELECT p.name FROM interface i JOIN interface p ON p.id = i.parent_id JOIN asset a ON a.id = i.asset_id
		WHERE a.display_name = ? AND i.name = ?`), "leaf1", "Ethernet2").Scan(&parent)
	if parent != "Port-Channel1" {
		t.Errorf("padre di Ethernet2: %q", parent)
	}

	// Riepilogo VLAN 10.
	v10, err := s.ListVLANs(ctx, 10)
	if err != nil || len(v10) != 1 {
		t.Fatalf("ListVLANs: %v %v", v10, err)
	}
	if x := v10[0]; len(x.Devices) != 2 || len(x.Networks) != 1 || len(x.VNIs) != 1 || x.VNIs[0] != 10010 || x.Count != 7 || len(x.Members) != 7 {
		t.Errorf("VLAN 10: %+v", x)
	}
	all, _ := s.ListVLANs(ctx, 0)
	if len(all) < 5 || all[0].Members != nil {
		t.Errorf("elenco VLAN (senza membri): %+v", all)
	}
	// Filtro degli IP per VLAN.
	rows, err := s.ListIPs(ctx, model.IPFilter{VLAN: 10})
	if err != nil || len(rows) != 1 || rows[0].AssetName != "galaxy01" {
		t.Errorf("IP in VLAN 10: %+v %v", rows, err)
	}
	if _, err := s.ListIPs(ctx, model.IPFilter{VLAN: 5000}); err == nil {
		t.Error("VLAN 5000 accettata")
	}
	// VNI.
	vnis, err := s.ListVNIs(ctx)
	if err != nil || len(vnis) != 5 || vnis[len(vnis)-1].VNI != 100001 || len(vnis[len(vnis)-1].Networks) != 1 {
		t.Errorf("VNI: %+v %v", vnis, err)
	}

	// Controlli.
	if _, err := s.Reconcile(ctx, 7); err != nil {
		t.Fatal(err)
	}
	got := openFindings(t, s)
	want := map[string]int{RuleNativeVLAN: 1, RuleTrunkVLANs: 1, RuleVNIMissing: 1, RuleMLAGDomain: 2}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: attesi %d, trovati %d (%v)", k, v, got[k], got)
		}
	}

	// leaf1: tolta la VLAN 20 dal trunk e disattivato l'MLAG; leaf2 allineato.
	l1.Interfaces[0].VLANs = append(pv("native", 99), pv("tagged", 10, 30)...)
	l1.MLAG = nil
	l1.VNIs = l1.VNIs[:1]
	st = ingest(t, s, "arista", &collector.Result{Assets: []collector.FoundAsset{l1}, PolledRefs: []string{l1.Ref}, Links: res.Links[:1]})
	if st.VLANMembersRemoved != 2 || st.VLANMembersNew != 2 {
		t.Errorf("seconda lettura: %+v", st)
	}
	var mlags int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mlag`).Scan(&mlags)
	if mlags != 1 {
		t.Errorf("MLAG disattivato su leaf1: righe %d", mlags)
	}
	s.Reconcile(ctx, 7)
	got = openFindings(t, s)
	for _, r := range []string{RuleNativeVLAN, RuleTrunkVLANs, RuleVNIMissing, RuleMLAGDomain} {
		if got[r] != 0 {
			t.Errorf("%s non si è chiuso: %v", r, got)
		}
	}
}

func TestVLANList(t *testing.T) {
	if s := vlanList([]int{1, 2, 3, 5, 7, 8}); s != "1-3,5,7-8" {
		t.Errorf("vlanList: %s", s)
	}
}
