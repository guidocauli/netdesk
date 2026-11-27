package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/pressly/goose/v3"
	"testing"

	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

// openTest apre SQLite in una cartella temporanea. Con NETDESK_TEST_DSN si
// può far girare lo stesso test su MySQL o PostgreSQL.
func openTest(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("NETDESK_TEST_DSN")
	if dsn == "" {
		dsn = "sqlite://" + filepath.Join(t.TempDir(), "test.db")
	}
	s, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if os.Getenv("NETDESK_TEST_DSN") != "" {
		// Database condiviso: si riparte da uno schema vuoto a ogni test.
		if err := s.Migrate(); err != nil {
			t.Fatal(err)
		}
		if err := goose.DownTo(s.DB, s.D.MigrationsDir(), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	return s
}

func mustAddr(t *testing.T, s string) ipaddr.Addr {
	a, _, err := ipaddr.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAllVMAddressesAndFilters(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	hv := &model.Asset{Kind: model.KindHypervisor, DisplayName: "pve07"}
	if err := s.InsertAsset(ctx, hv); err != nil {
		t.Fatal(err)
	}
	vm := &model.Asset{Kind: model.KindVM, DisplayName: "galaxy01", HostedOn: hv.ID, VMUUID: "0b4f3c52-6a3e-4e2b-9f27-1c2d3e4f5a6b"}
	if err := s.InsertAsset(ctx, vm); err != nil {
		t.Fatal(err)
	}
	ifc := &model.Interface{AssetID: vm.ID, Name: "eth0", MAC: "BC:24:11:AA:BB:CC", Kind: "virtual"}
	if err := s.InsertInterface(ctx, ifc); err != nil {
		t.Fatal(err)
	}
	for i, a := range []string{"10.10.5.20", "10.20.0.7", "2001:db8:10::20", "fe80::be24:11ff:feaa:bbcc"} {
		ip := &model.IPAddress{InterfaceID: ifc.ID, Address: mustAddr(t, a), IsPrimary: i == 0, Source: "proxmox"}
		if err := s.InsertIP(ctx, ip); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.InsertNetwork(ctx, &model.Network{CIDR: "10.10.0.0/16", Name: "servizi"}); err != nil {
		t.Fatal(err)
	}

	check := func(name string, f model.IPFilter, want int) {
		t.Helper()
		rows, err := s.ListIPs(ctx, f)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(rows) != want {
			t.Errorf("%s: attesi %d indirizzi, trovati %d: %+v", name, want, len(rows), rows)
		}
	}
	check("tutti tranne link-local", model.IPFilter{}, 3)
	check("tutti con link-local", model.IPFilter{IncludeLinkLocal: true}, 4)
	check("solo IPv4", model.IPFilter{Family: ipaddr.V4}, 2)
	check("solo IPv6", model.IPFilter{Family: ipaddr.V6}, 1)
	check("rete 10.10.0.0/16", model.IPFilter{Network: "10.10.0.0/16"}, 1)
	check("rete IPv6 /48", model.IPFilter{Network: "2001:db8:10::/48"}, 1)
	check("rete + famiglia", model.IPFilter{Network: "10.0.0.0/8", Family: ipaddr.V4, AssetKind: model.KindVM}, 2)
	check("hypervisor", model.IPFilter{AssetKind: model.KindHypervisor}, 0)

	rows, _ := s.ListIPs(ctx, model.IPFilter{Family: ipaddr.V4})
	if rows[0].Address != "10.10.5.20" || !rows[0].IsPrimary || rows[0].MAC != "bc:24:11:aa:bb:cc" {
		t.Errorf("riga inattesa: %+v", rows[0])
	}
}

func TestProvisionalAsset(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a, err := s.ProvisionalAssetForIP(ctx, mustAddr(t, "192.168.50.9"), "nmap")
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != model.StatusProvisional {
		t.Errorf("stato atteso provisional, trovato %s", a.Status)
	}
	var n int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM finding WHERE rule = 'provisional_asset'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("finding atteso: n=%d err=%v", n, err)
	}
}

func TestPrune(t *testing.T) {
	s := openTest(t)
	if _, err := s.PruneObservations(context.Background(), 14); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PruneObservations(context.Background(), 0); err == nil {
		t.Error("retention 0 deve essere rifiutata")
	}
}

func TestParseDSN(t *testing.T) {
	cases := map[string]string{
		"sqlite:///var/lib/netdesk/netdesk.db":             "sqlite",
		"netdesk.db":                                       "sqlite",
		"mysql://nd:pw@tcp(db:3306)/netdesk":               "mysql",
		"postgres://nd:pw@db:5432/netdesk?sslmode=require": "postgres",
	}
	for in, want := range cases {
		d, _, err := ParseDSN(in)
		if err != nil || d.Name() != want {
			t.Errorf("%s: atteso %s, err=%v", in, want, err)
		}
	}
	if _, _, err := ParseDSN("oracle://x:secret@h/db"); err == nil {
		t.Error("DSN sconosciuta accettata")
	} else if contains(err.Error(), "secret") {
		t.Error("la password compare nel messaggio di errore")
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
