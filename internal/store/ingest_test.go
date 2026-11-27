package store

import (
	"context"
	"testing"

	"netdesk/internal/collector"
	"netdesk/internal/model"
)

func sampleResult(t *testing.T, vmName string) *collector.Result {
	ip := func(s string, primary bool) collector.FoundIP {
		return collector.FoundIP{Addr: mustAddr(t, s), PrefixLen: 24, Primary: primary}
	}
	return &collector.Result{Assets: []collector.FoundAsset{
		{Ref: "proxmox:pve07/qemu/142", Kind: "vm", Name: vmName, VMUUID: "0b4f3c52-6a3e-4e2b-9f27-1c2d3e4f5a6b",
			HostRef: "proxmox:pve07", OSName: "Debian GNU/Linux 13 (trixie)",
			Interfaces: []collector.FoundInterface{{Name: "eth0", MAC: "bc:24:11:aa:bb:cc", Kind: "virtual",
				IPs: []collector.FoundIP{ip("10.10.5.20", true), ip("10.10.5.21", false), ip("2001:db8:10::20", false)}}}},
		{Ref: "proxmox:pve07", Kind: "hypervisor", Name: "pve07"},
	}}
}

func TestIngestIdempotentAndHostedOn(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.InsertNetwork(ctx, &model.Network{CIDR: "10.10.5.0/24"}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertNetwork(ctx, &model.Network{CIDR: "10.10.0.0/16"}); err != nil {
		t.Fatal(err)
	}

	sc, _ := s.StartScan(ctx, "proxmox", "https://pve:8006", "")
	st, err := s.Ingest(ctx, sc, sampleResult(t, "galaxy01"))
	if err != nil {
		t.Fatal(err)
	}
	if st.AssetsNew != 2 || st.IPsNew != 3 {
		t.Errorf("prima raccolta: %+v", st)
	}
	if err := s.FinishScan(ctx, sc, "ok", st); err != nil {
		t.Fatal(err)
	}

	sc2, _ := s.StartScan(ctx, "proxmox", "https://pve:8006", "")
	st2, err := s.Ingest(ctx, sc2, sampleResult(t, "galaxy01-new"))
	if err != nil {
		t.Fatal(err)
	}
	if st2.AssetsNew != 0 || st2.IPsNew != 0 || st2.IPsSeen != 3 || st2.Changes != 1 {
		t.Errorf("seconda raccolta: %+v", st2)
	}

	var hosted, netCIDR string
	err = s.DB.QueryRow(s.q(`SELECT h.display_name FROM asset v JOIN asset h ON h.id = v.hosted_on WHERE v.kind = 'vm'`)).Scan(&hosted)
	if err != nil || hosted != "pve07" {
		t.Errorf("hosted_on: %q %v", hosted, err)
	}
	err = s.DB.QueryRow(s.q(`SELECT n.cidr FROM ip_address ip JOIN network n ON n.id = ip.network_id WHERE ip.is_primary = ?`), s.D.Bool(true)).Scan(&netCIDR)
	if err != nil || netCIDR != "10.10.5.0/24" {
		t.Errorf("rete più specifica attesa 10.10.5.0/24, trovata %q (%v)", netCIDR, err)
	}
	var obs int
	s.DB.QueryRow(`SELECT COUNT(*) FROM observation`).Scan(&obs)
	if obs != 4 {
		t.Errorf("attese 4 osservazioni, trovate %d", obs)
	}
}

func TestIngestImportedNetworks(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.InsertNetwork(ctx, &model.Network{CIDR: "10.100.8.0/24", Name: "dichiarata", Origin: model.OriginDeclared}); err != nil {
		t.Fatal(err)
	}
	st := ingest(t, s, "proxmox", &collector.Result{Networks: []collector.FoundNetwork{
		{CIDR: "10.100.8.0/24", Name: "vnet1008", VLANID: 1008},
		{CIDR: "10.100.9.0/24", Name: "vnet1009", VLANID: 1009},
	}})
	if st.NetworksNew != 1 {
		t.Errorf("attesa 1 rete importata, %d", st.NetworksNew)
	}
	var name, origin string
	s.DB.QueryRowContext(ctx, s.q(`SELECT name, origin FROM network WHERE vlan_id = ?`), 1009).Scan(&name, &origin)
	if origin != "imported" {
		t.Errorf("origine attesa imported, trovata %q", origin)
	}
	var declared int
	s.DB.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM network WHERE name = ?`), "dichiarata").Scan(&declared)
	if declared != 1 {
		t.Error("la rete dichiarata a mano è stata sovrascritta")
	}
}

// Le porte di uno switch con lo stesso MAC non devono essere fuse; due schede
// di una VM sulla stessa rete (stesso nome) nemmeno.
func TestInterfacesNotMerged(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sw := collector.FoundAsset{Ref: "snmp:sw1", Kind: "netdev", Name: "sw1", Interfaces: []collector.FoundInterface{
		{Name: "Gi1/0/1", MAC: "00:11:22:33:44:55"}, {Name: "Gi1/0/2", MAC: "00:11:22:33:44:55"}, {Name: "Gi1/0/3", MAC: "00:11:22:33:44:55"}}}
	vm := collector.FoundAsset{Ref: "vsphere:vc/vm/vm-1", Kind: "vm", Name: "web", Interfaces: []collector.FoundInterface{
		{Name: "VM Network", MAC: "00:50:56:00:00:01"}, {Name: "VM Network", MAC: "00:50:56:00:00:02"}}}
	for i := 0; i < 2; i++ { // anche alla seconda raccolta
		ingest(t, s, "mix", &collector.Result{Assets: []collector.FoundAsset{sw, vm}})
	}
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM interface`).Scan(&n)
	if n != 5 {
		t.Errorf("attese 5 interfacce, trovate %d", n)
	}
}

func TestIPRemovedAndImportedNetworkSameRun(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	vm := func(ips ...string) collector.FoundAsset {
		a := collector.FoundAsset{Ref: "proxmox:pve/qemu/1", Kind: "vm", Name: "web",
			Interfaces: []collector.FoundInterface{{Name: "eth0", MAC: "bc:24:11:00:00:01"}}}
		for _, ip := range ips {
			a.Interfaces[0].IPs = append(a.Interfaces[0].IPs, collector.FoundIP{Addr: mustAddr(t, ip), PrefixLen: 24})
		}
		return a
	}
	// Prima raccolta: rete SDN e VM nello stesso risultato.
	ingest(t, s, "proxmox", &collector.Result{
		Networks: []collector.FoundNetwork{{CIDR: "10.10.5.0/24", Name: "vnet5"}},
		Assets:   []collector.FoundAsset{vm("10.10.5.20", "10.10.5.21")},
	})
	var withNet int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_address WHERE network_id IS NOT NULL`).Scan(&withNet)
	if withNet != 2 {
		t.Errorf("gli IP devono avere la rete importata nella stessa raccolta: %d su 2", withNet)
	}
	// nmap vede un servizio sull'IP che poi sparirà.
	ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{
		scanned(t, "10.10.5.21", "", "10.10.5.21", collector.FoundService{Proto: "tcp", Port: 80, State: "open"}),
	}})
	// Seconda raccolta: la VM ha perso 10.10.5.21.
	st := ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vm("10.10.5.20")}})
	if st.IPsRemoved != 1 {
		t.Errorf("atteso 1 IP rimosso: %+v", st)
	}
	rows, _ := s.ListIPs(ctx, model.IPFilter{})
	if len(rows) != 1 || rows[0].Address != "10.10.5.20" {
		t.Errorf("indirizzi dopo la rimozione: %+v", rows)
	}
	// VM spenta: nessun IP riportato, nessuna rimozione.
	st = ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vm()}})
	if st.IPsRemoved != 0 {
		t.Errorf("una scheda senza IP riportati non deve perdere i suoi: %+v", st)
	}
}
