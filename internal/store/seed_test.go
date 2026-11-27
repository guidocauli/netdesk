package store

import (
	"context"
	"fmt"
	"os"
	"testing"

	"netdesk/internal/collector"
)

// TestSeedDemo crea un database dimostrativo per le prove dell'interfaccia:
// NETDESK_SEED_DB=/percorso/demo.db go test -run TestSeedDemo ./internal/store/
func TestSeedDemo(t *testing.T) {
	path := os.Getenv("NETDESK_SEED_DB")
	if path == "" {
		t.Skip("NETDESK_SEED_DB non impostato")
	}
	os.Remove(path)
	s, err := Open("sqlite://" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	viewScenario(t, s)
	// Nomi ostili da sorgenti esterne: non devono mai diventare HTML.
	ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{
		scanned(t, "10.10.99.66", "", `<img src=x onerror="window.__xss=1">`),
	}})
	ingest(t, s, "dns", &collector.Result{Zones: []collector.ZoneSync{{Server: "ns1", Zone: "lan"}},
		DNSRecords: []collector.FoundDNSRecord{dnsRec("lan", `<script>window.__xss=2</script>.lan`, "A", "10.66.66.66")}})
	if _, err := s.Reconcile(context.Background(), 7); err != nil {
		t.Fatal(err)
	}
}

// TestSeedLarge crea una rete grande (20 switch in catena, 24 host per switch,
// 10 hypervisor con 20 VM) per provare la mappa: NETDESK_SEED_LARGE=/percorso.db
func TestSeedLarge(t *testing.T) {
	path := os.Getenv("NETDESK_SEED_LARGE")
	if path == "" {
		t.Skip("NETDESK_SEED_LARGE non impostato")
	}
	os.Remove(path)
	s, err := Open("sqlite://" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(); err != nil {
		t.Fatal(err)
	}
	var assets []collector.FoundAsset
	for h := 0; h < 10; h++ {
		hv := collector.FoundAsset{Ref: fmt.Sprintf("proxmox:pve/node/pve%02d", h), Kind: "hypervisor", Name: fmt.Sprintf("pve%02d", h)}
		assets = append(assets, hv)
		for v := 0; v < 20; v++ {
			vm := vmAsset(t, fmt.Sprintf("%d", h*100+v), fmt.Sprintf("vm-%02d-%02d", h, v), "", fmt.Sprintf("bc:24:11:00:%02x:%02x", h, v),
				fmt.Sprintf("10.20.%d.%d", h, v+10))
			vm.HostRef = hv.Ref
			assets = append(assets, vm)
		}
	}
	ingest(t, s, "proxmox", &collector.Result{Assets: assets})
	var sws []collector.FoundAsset
	var links []collector.FoundLink
	var hosts []collector.FoundAsset
	for i := 0; i < 20; i++ {
		ref := fmt.Sprintf("snmp:lab/sw%02d", i)
		sw := collector.FoundAsset{Ref: ref, Kind: "netdev", Name: fmt.Sprintf("sw%02d", i)}
		for p := 1; p <= 26; p++ {
			sw.Interfaces = append(sw.Interfaces, collector.FoundInterface{Name: fmt.Sprintf("Gi0/%d", p)})
		}
		sws = append(sws, sw)
		if i > 0 {
			links = append(links, collector.FoundLink{LocalRef: ref, LocalPort: "Gi0/25", RemoteName: fmt.Sprintf("sw%02d", i-1), RemotePort: "Gi0/26", Method: "lldp"})
		}
		for p := 1; p <= 24; p++ {
			mac := fmt.Sprintf("00:1b:21:%02x:00:%02x", i, p)
			hosts = append(hosts, collector.FoundAsset{Ref: "x:" + mac, Kind: "physical", Name: fmt.Sprintf("host-%02d-%02d", i, p),
				Interfaces: []collector.FoundInterface{{Name: "eth0", MAC: mac}}})
			links = append(links, collector.FoundLink{LocalRef: ref, LocalPort: fmt.Sprintf("Gi0/%d", p), RemoteMAC: mac, Method: "fdb", VLAN: 10})
		}
	}
	ingest(t, s, "inventory", &collector.Result{Assets: hosts})
	refs := []string{}
	for _, sw := range sws {
		refs = append(refs, sw.Ref)
	}
	st := ingest(t, s, "snmp", &collector.Result{Assets: sws, Links: links, PolledRefs: refs})
	t.Logf("collegamenti: %+v", st.LinksNew)
}
