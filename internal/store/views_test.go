package store

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"netdesk/internal/collector"
)

// viewScenario: due leaf con VLAN, VXLAN e MLAG, un hypervisor con una VM in
// VLAN 10, una porta FDB verso la VM, un host sconosciuto con servizi, DNS,
// directory e riconciliazione.
func viewScenario(t *testing.T, s *Store) (vmID string) {
	t.Helper()
	ctx := context.Background()
	l1 := leaf(t, "leaf1", "10.0.250.1", "dom-A", "10.0.250.2", 1, []int{10},
		collector.FoundVNI{VNI: 10010, VLAN: 10, SourceIP: "10.0.250.1", RemoteVTEPs: []string{"10.0.250.2"}})
	l2 := leaf(t, "leaf2", "10.0.250.2", "dom-A", "10.0.250.1", 1, []int{10},
		collector.FoundVNI{VNI: 10010, VLAN: 10, SourceIP: "10.0.250.2", RemoteVTEPs: []string{"10.0.250.1"}})
	hv := collector.FoundAsset{Ref: "proxmox:pve/node/pve07", Kind: "hypervisor", Name: "pve07",
		Interfaces: []collector.FoundInterface{{Name: "vmbr0", IPs: []collector.FoundIP{{Addr: mustAddr(t, "10.10.0.7"), PrefixLen: 24}}}}}
	vm := vmAsset(t, "142", "galaxy01", "", "bc:24:11:aa:bb:cc", "10.10.10.20", "fe80::1")
	vm.HostRef = hv.Ref
	vm.Interfaces[0].VLANs, vm.Interfaces[0].VLANsKnown = pv("access", 10), true
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{hv, vm},
		Networks: []collector.FoundNetwork{{CIDR: "10.10.10.0/24", Name: "servizi", VLANID: 10}}})
	ingest(t, s, "arista", &collector.Result{Assets: []collector.FoundAsset{l1, l2}, PolledRefs: []string{l1.Ref, l2.Ref},
		Links: []collector.FoundLink{
			{LocalRef: l1.Ref, LocalPort: "Ethernet1", RemoteName: "leaf2", RemotePort: "Ethernet1", Method: "lldp"},
			{LocalRef: l2.Ref, LocalPort: "Ethernet1", RemoteName: "leaf1", RemotePort: "Ethernet1", Method: "lldp"},
			{LocalRef: l1.Ref, LocalPort: "Ethernet2", RemoteMAC: "bc:24:11:aa:bb:cc", Method: "fdb", VLAN: 10},
		}})
	ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{
		scanned(t, "10.10.10.20", "", "galaxy01", collector.FoundService{Proto: "tcp", Port: 22, State: "open", Name: "ssh", Product: "OpenSSH"}),
		scanned(t, "10.10.99.5", "", "ignoto"),
	}})
	ingest(t, s, "ldap", dirResult("ipa", "freeipa", collector.FoundDirectoryObject{DN: "fqdn=galaxy01", FQDN: "galaxy01.lan",
		MACs: []string{"bc:24:11:aa:bb:cc"}, OS: "Debian 13"}))
	if _, err := s.Reconcile(ctx, 7); err != nil {
		t.Fatal(err)
	}
	ids, err := s.strings(ctx, `SELECT `+textCol(s.D, "id")+` FROM asset WHERE display_name = ?`, "galaxy01")
	if err != nil || len(ids) != 1 {
		t.Fatalf("id della VM: %v %v", ids, err)
	}
	return ids[0]
}

func TestViews(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	vmID := viewScenario(t, s)

	sum, err := s.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.AssetsByKind["netdev"] != 2 || sum.AssetsByKind["vm"] != 1 || sum.AssetsByKind["unknown"] != 1 ||
		sum.VLANs != 2 || sum.VNIs != 1 || sum.LinksByMethod["lldp"] != 2 || sum.LinksByMethod["fdb"] != 1 ||
		sum.FindingsByRule[RuleProvisional] != 1 || len(sum.LastScans) != 4 || sum.LastScans[0].Collector != "ldap" {
		t.Errorf("riepilogo: %+v", sum)
	}

	all, err := s.ListAssets(ctx, AssetFilter{})
	if err != nil || len(all) != 5 {
		t.Fatalf("inventario: %d %v", len(all), err)
	}
	byIP, _ := s.ListAssets(ctx, AssetFilter{Query: "10.10.10.20"})
	if len(byIP) != 1 || byIP[0].Name != "galaxy01" || byIP[0].IPs[0] != "10.10.10.20" || len(byIP[0].IPs) != 1 {
		t.Errorf("ricerca per IP (link-local esclusi): %+v", byIP)
	}
	if r, _ := s.ListAssets(ctx, AssetFilter{Kind: "netdev", Query: "LEAF"}); len(r) != 2 {
		t.Errorf("ricerca per nome e tipo: %d", len(r))
	}
	if r, _ := s.ListAssets(ctx, AssetFilter{Status: "provisional"}); len(r) != 1 || r[0].Findings != 1 || r[0].Warnings != 1 {
		t.Errorf("provvisori con finding: %+v", r)
	}
	if r, _ := s.ListAssets(ctx, AssetFilter{Query: "nessuno"}); r == nil || len(r) != 0 {
		t.Errorf("nessun risultato deve essere un elenco vuoto, non nil")
	}

	d, err := s.GetAsset(ctx, vmID)
	if err != nil {
		t.Fatal(err)
	}
	if d.HostedOn != "pve07" || d.HostedOnID == "" || d.Warnings != 0 || d.OS != "Debian 13" || len(d.Interfaces) != 1 || len(d.Interfaces[0].VLANs) != 1 ||
		d.Interfaces[0].VLANs[0] != "10 access" || len(d.Interfaces[0].IPs) != 2 || len(d.Services) != 1 ||
		d.Services[0].Address != "10.10.10.20" || len(d.Links) != 1 || d.Links[0].Method != "fdb" ||
		len(d.Directory) != 1 || len(d.Refs) != 1 {
		t.Errorf("scheda VM: %+v", d)
	}
	host, _ := s.ListAssets(ctx, AssetFilter{Kind: "hypervisor"})
	hd, err := s.GetAsset(ctx, host[0].ID)
	if err != nil || len(hd.Guests) != 1 || hd.Guests[0] != "galaxy01" {
		t.Errorf("hypervisor: %+v %v", hd, err)
	}
	sw, _ := s.ListAssets(ctx, AssetFilter{Query: "leaf1"})
	sd, err := s.GetAsset(ctx, sw[0].ID)
	if err != nil || len(sd.VLANs) != 2 || len(sd.VNIs) != 1 || sd.MLAG["domain"] != "dom-A" || len(sd.Links) != 3 {
		t.Errorf("leaf1: VLAN %d VNI %d MLAG %v link %d (%v)", len(sd.VLANs), len(sd.VNIs), sd.MLAG, len(sd.Links), err)
	}
	for _, bad := range []string{"x", "00000000-0000-0000-0000-000000000000", "'; DROP TABLE asset; --"} {
		if _, err := s.GetAsset(ctx, bad); !errors.Is(err, ErrNotFound) {
			t.Errorf("id %q: %v", bad, err)
		}
	}

	g, err := s.Map(ctx, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, e := range g.Edges {
		kinds[e.Kind]++
	}
	// 2 leaf + hypervisor + VM; il provvisorio non è collegato e non compare
	if len(g.Nodes) != 4 || kinds["l2"] != 1 || kinds["fdb"] != 1 || kinds["hosted"] != 1 {
		t.Errorf("mappa: %d nodi, archi %v", len(g.Nodes), kinds)
	}
	g, _ = s.Map(ctx, 0, false)
	if len(g.Edges) != 2 || len(g.Nodes) != 4 {
		t.Errorf("mappa senza archi VM: %d nodi %d archi", len(g.Nodes), len(g.Edges))
	}
	g, _ = s.Map(ctx, 10, true)
	if len(g.Nodes) != 3 { // l'hypervisor non è in VLAN 10
		t.Errorf("mappa VLAN 10: %+v", g.Nodes)
	}
	g, _ = s.Map(ctx, 99, true)
	if len(g.Nodes) != 0 || len(g.Edges) != 0 {
		t.Errorf("VLAN inesistente: %+v", g)
	}
	if _, err := s.Map(ctx, 5000, true); err == nil {
		t.Error("VLAN 5000 accettata")
	}
}

// La scheda e l'inventario devono mostrare gli stessi indirizzi di
// riepilogo: niente link-local, primario per primo.
func TestAssetIPsConsistent(t *testing.T) {
	s := openTest(t)
	viewScenario(t, s)
	ctx := context.Background()
	// Un link-local non primario e un secondo indirizzo su un'altra scheda.
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{{
		Ref: "proxmox:pve07/qemu/900", Kind: "vm", Name: "multi", HostRef: "proxmox:pve07",
		Interfaces: []collector.FoundInterface{
			{Name: "eth0", MAC: "bc:24:11:09:00:01", IPs: []collector.FoundIP{
				{Addr: mustAddr(t, "fe80::9"), PrefixLen: 64}, {Addr: mustAddr(t, "10.9.0.2"), PrefixLen: 24}}},
			{Name: "eth1", MAC: "bc:24:11:09:00:02", IPs: []collector.FoundIP{
				{Addr: mustAddr(t, "10.9.0.1"), PrefixLen: 24, Primary: true}}},
		}}}})
	rows, err := s.ListAssets(ctx, AssetFilter{})
	if err != nil {
		t.Fatal(err)
	}
	checked := false
	for _, r := range rows {
		d, err := s.GetAsset(ctx, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(d.IPs) != fmt.Sprint(r.IPs) && !(len(d.IPs) == 0 && len(r.IPs) == 0) {
			t.Errorf("%s: scheda %v, inventario %v", r.Name, d.IPs, r.IPs)
		}
		if r.Name == "multi" {
			checked = true
			if len(d.IPs) != 2 || d.IPs[0] != "10.9.0.1" {
				t.Errorf("multi: %v", d.IPs)
			}
			all := 0
			for _, f := range d.Interfaces {
				all += len(f.IPs)
			}
			if all != 3 {
				t.Errorf("le interfacce devono mostrare anche il link-local: %d", all)
			}
		}
	}
	if !checked {
		t.Fatal("asset multi non trovato")
	}
}
