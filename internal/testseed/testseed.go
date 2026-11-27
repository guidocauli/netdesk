// Package testseed crea una piccola rete di prova per i test di backend e GUI.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package testseed

import (
	"context"
	"path/filepath"
	"testing"

	"netdesk/internal/collector"
	"netdesk/internal/ipaddr"
	"netdesk/internal/store"
)

func ingest(t testing.TB, s *store.Store, kind string, res *collector.Result) {
	t.Helper()
	ctx := context.Background()
	sc, err := s.StartScan(ctx, kind, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.Ingest(ctx, sc, res)
	if err != nil {
		t.Fatalf("%s: %v", kind, err)
	}
	s.FinishScan(ctx, sc, "ok", st)
}

func addr(s string) ipaddr.Addr {
	a, _, err := ipaddr.Parse(s)
	if err != nil {
		panic(err)
	}
	return a
}

func ip(a string, primary bool) collector.FoundIP {
	return collector.FoundIP{Addr: addr(a), PrefixLen: 24, Primary: primary}
}

// Seed crea una piccola rete con tutti i tipi di dato che la GUI mostra.
func Seed(t testing.TB) *store.Store {
	t.Helper()
	st, err := store.Open("sqlite://" + filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	hv := "proxmox:pve/node/pve01"
	ingest(t, st, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		{Ref: hv, Kind: "hypervisor", Name: "pve01", Interfaces: []collector.FoundInterface{
			{Name: "eno1", MAC: "aa:bb:cc:00:00:01", IPs: []collector.FoundIP{ip("10.10.0.11", true)}}}},
		{Ref: "proxmox:pve/qemu/100", Kind: "vm", Name: "galaxy", HostRef: hv, Interfaces: []collector.FoundInterface{
			{Name: "eth0", MAC: "bc:24:11:00:00:01", Kind: "virtual", VLANs: []collector.FoundPortVLAN{{VLAN: 10, Mode: "access"}}, VLANsKnown: true,
				IPs: []collector.FoundIP{ip("10.10.1.5", true), ip("2001:db8::5", false)}}}},
		{Ref: "proxmox:pve/qemu/101", Kind: "vm", Name: "web <b>01</b>", HostRef: hv, Interfaces: []collector.FoundInterface{
			{Name: "eth0", MAC: "bc:24:11:00:00:02", Kind: "virtual", IPs: []collector.FoundIP{ip("10.10.1.6", true)}}}},
	}})
	ingest(t, st, "snmp", &collector.Result{Assets: []collector.FoundAsset{
		{Ref: "snmp:lab/sw01", Kind: "netdev", Name: "sw01", Interfaces: []collector.FoundInterface{{Name: "Gi0/1"}, {Name: "Gi0/2"}}},
	}, Links: []collector.FoundLink{{LocalRef: "snmp:lab/sw01", LocalPort: "Gi0/1", RemoteName: "pve01", RemotePort: "eno1", Method: "lldp"}}})
	ingest(t, st, "nmap", &collector.Result{Assets: []collector.FoundAsset{{Ref: "nmap:10.10.1.99", Kind: "unknown", Scanned: true,
		Interfaces: []collector.FoundInterface{{IPs: []collector.FoundIP{{Addr: addr("10.10.1.99")}}}}}}})
	ingest(t, st, "dns", &collector.Result{Zones: []collector.ZoneSync{{Server: "ns1", Zone: "lan"}},
		DNSRecords: []collector.FoundDNSRecord{{Server: "ns1", Zone: "lan", Name: "old.lan", Type: "A", Value: "10.66.0.1", TTL: 300}}})
	if _, err := st.Reconcile(context.Background(), 7); err != nil {
		t.Fatal(err)
	}
	return st
}

// Empty crea un database vuoto.
func Empty(t testing.TB) *store.Store {
	t.Helper()
	st, err := store.Open("sqlite://" + filepath.Join(t.TempDir(), "empty.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	return st
}
