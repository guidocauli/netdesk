package store

import (
	"context"
	"testing"

	"netdesk/internal/collector"
)

func vmAsset(t *testing.T, vmid, name, uuid, mac string, ips ...string) collector.FoundAsset {
	fi := collector.FoundInterface{Name: "eth0", MAC: mac, Kind: "virtual"}
	for i, a := range ips {
		fi.IPs = append(fi.IPs, collector.FoundIP{Addr: mustAddr(t, a), PrefixLen: 24, Primary: i == 0})
	}
	return collector.FoundAsset{Ref: "proxmox:pve07/qemu/" + vmid, Kind: "vm", Name: name, VMUUID: uuid,
		HostRef: "proxmox:pve07", Interfaces: []collector.FoundInterface{fi}}
}

func scanned(t *testing.T, ip, mac, name string, svcs ...collector.FoundService) collector.FoundAsset {
	a := mustAddr(t, ip)
	for i := range svcs {
		svcs[i].Addr = a
	}
	return collector.FoundAsset{Ref: "nmap:" + ip, Kind: "unknown", Name: name, Scanned: true,
		Interfaces: []collector.FoundInterface{{MAC: mac, IPs: []collector.FoundIP{{Addr: a}}}}, Services: svcs}
}

func dnsRec(zone, name, typ, value string) collector.FoundDNSRecord {
	return collector.FoundDNSRecord{Server: "ns1", Zone: zone, Name: name, Type: typ, Value: value, TTL: 300}
}

func ingest(t *testing.T, s *Store, kind string, res *collector.Result) *IngestStats {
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
	return st
}

func openFindings(t *testing.T, s *Store) map[string]int {
	t.Helper()
	rows, err := s.ListFindings(context.Background(), FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, r := range rows {
		out[r.Rule]++
	}
	return out
}

func TestOrphanReport(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()

	// Proxmox: due VM, una con DNS e una senza.
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		{Ref: "proxmox:pve07", Kind: "hypervisor", Name: "pve07"},
		vmAsset(t, "142", "galaxy01", "0b4f3c52-6a3e-4e2b-9f27-1c2d3e4f5a6b", "bc:24:11:aa:bb:cc", "10.10.5.20", "2001:db8:10::20"),
		vmAsset(t, "143", "db01", "1b4f3c52-6a3e-4e2b-9f27-1c2d3e4f5a6b", "bc:24:11:aa:bb:dd", "10.10.5.30"),
	}})

	// DNS: un record orfano, un PTR sbagliato.
	zones := []collector.ZoneSync{{Server: "ns1", Zone: "elixirservices.lan"}, {Server: "ns1", Zone: "5.10.10.in-addr.arpa"}}
	ingest(t, s, "dns", &collector.Result{Zones: zones, DNSRecords: []collector.FoundDNSRecord{
		dnsRec("elixirservices.lan", "galaxy01.elixirservices.lan", "A", "10.10.5.20"),
		dnsRec("elixirservices.lan", "galaxy01.elixirservices.lan", "AAAA", "2001:db8:10::20"),
		dnsRec("elixirservices.lan", "old.elixirservices.lan", "A", "10.10.5.99"),
		dnsRec("5.10.10.in-addr.arpa", "20.5.10.10.in-addr.arpa", "PTR", "galaxy01.elixirservices.lan"),
		dnsRec("5.10.10.in-addr.arpa", "30.5.10.10.in-addr.arpa", "PTR", "galaxy01.elixirservices.lan"),
	}})

	// nmap: galaxy01 per MAC, db01 per IP, un host sconosciuto.
	st := ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{
		scanned(t, "10.10.5.20", "bc:24:11:aa:bb:cc", "galaxy01.elixirservices.lan",
			collector.FoundService{Proto: "tcp", Port: 22, State: "open", Name: "ssh", Product: "OpenSSH"},
			collector.FoundService{Proto: "tcp", Port: 443, State: "open", Name: "https"}),
		scanned(t, "10.10.5.30", "", "10.10.5.30"),
		scanned(t, "10.10.5.77", "00:1b:21:12:34:56", "10.10.5.77"),
	}})
	if st.Attached != 2 || st.Provisional != 1 || st.ServicesNew != 2 {
		t.Errorf("nmap: %+v", st)
	}

	rs, err := s.Reconcile(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	got := openFindings(t, s)
	want := map[string]int{RuleDNSOrphan: 1, RuleNoDNS: 1, RulePTRMismatch: 1, RuleProvisional: 1}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("finding %s: attesi %d, trovati %d (%v, %+v)", k, v, got[k], got, rs)
		}
	}
	if len(got) != len(want) {
		t.Errorf("finding inattesi: %v", got)
	}
	// Seconda riconciliazione: nessun cambiamento, nessun duplicato.
	rs2, _ := s.Reconcile(ctx, 7)
	if rs2.Opened != 0 || rs2.Closed != 0 {
		t.Errorf("riconciliazione ripetuta non idempotente: %+v", rs2)
	}

	// Proxmox ora conosce l'IP del provvisorio: il provvisorio si ritira.
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		{Ref: "proxmox:pve07", Kind: "hypervisor", Name: "pve07"},
		vmAsset(t, "150", "nuova01", "2b4f3c52-6a3e-4e2b-9f27-1c2d3e4f5a6b", "bc:24:11:aa:bb:ee", "10.10.5.77"),
	}})
	// Il DNS non ha più il record orfano.
	st = ingest(t, s, "dns", &collector.Result{Zones: zones[:1], DNSRecords: []collector.FoundDNSRecord{
		dnsRec("elixirservices.lan", "galaxy01.elixirservices.lan", "A", "10.10.5.20"),
		dnsRec("elixirservices.lan", "galaxy01.elixirservices.lan", "AAAA", "2001:db8:10::20"),
	}})
	if st.DNSRemoved != 1 {
		t.Errorf("atteso 1 record rimosso: %+v", st)
	}
	rs3, err := s.Reconcile(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	got = openFindings(t, s)
	if rs3.Retired != 1 || got[RuleProvisional] != 0 || got[RuleDNSOrphan] != 0 || got[RuleNoDNS] != 2 {
		t.Errorf("dopo la seconda raccolta: %+v %v", rs3, got)
	}
	all, _ := s.ListFindings(ctx, FindingFilter{State: FindingsAll})
	closed := 0
	for _, f := range all {
		if f.ClosedAt != nil {
			closed++
		}
	}
	if closed != 2 {
		t.Errorf("attesi 2 finding chiusi (provvisorio e orfano), trovati %d", closed)
	}
}

// Un MAC condiviso (proxy ARP, VRRP) non deve spostare un IP già noto su un altro asset.
func TestScannedPrefersKnownIPOverSharedMAC(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		vmAsset(t, "1", "router", "", "00:00:5e:00:01:01", "10.10.5.1"),
		vmAsset(t, "2", "server", "", "bc:24:11:00:00:02", "10.10.5.2"),
	}})
	ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{
		scanned(t, "10.10.5.2", "00:00:5e:00:01:01", "10.10.5.2"),
	}})
	var owner string
	err := s.DB.QueryRowContext(ctx, s.q(`SELECT a.display_name FROM ip_address ip JOIN interface i ON i.id = ip.interface_id
		JOIN asset a ON a.id = i.asset_id WHERE ip.source = ?`), "nmap").Scan(&owner)
	if err == nil {
		t.Errorf("l'IP 10.10.5.2 è stato duplicato sull'asset %q", owner)
	}
	var n int
	s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_address`).Scan(&n)
	if n != 2 {
		t.Errorf("attesi 2 indirizzi, trovati %d", n)
	}
}

func dirResult(name, flavor string, objs ...collector.FoundDirectoryObject) *collector.Result {
	return &collector.Result{Directory: &collector.FoundDirectory{Name: name, Flavor: flavor, URL: "ldaps://x", BaseDN: "dc=x"}, DirObjects: objs}
}

func boolp(b bool) *bool { return &b }

func TestDirectoryLinking(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		vmAsset(t, "142", "galaxy01", "", "bc:24:11:aa:bb:cc", "10.10.5.20"),
		vmAsset(t, "143", "db01", "", "bc:24:11:aa:bb:dd", "10.10.5.30"),
	}})
	ingest(t, s, "dns", &collector.Result{Zones: []collector.ZoneSync{{Server: "ns1", Zone: "lan"}},
		DNSRecords: []collector.FoundDNSRecord{dnsRec("lan", "galaxy.lan", "A", "10.10.5.20")}})

	st := ingest(t, s, "ldap", dirResult("ad", "ad",
		collector.FoundDirectoryObject{DN: "CN=GALAXY,DC=x", CN: "GALAXY", FQDN: "galaxy.lan", Enabled: boolp(true)},
		collector.FoundDirectoryObject{DN: "CN=DB01,DC=x", CN: "DB01", FQDN: "db01.elixirservices.lan", OS: "Windows Server 2022", Enabled: boolp(false)},
		collector.FoundDirectoryObject{DN: "CN=PC99,DC=x", CN: "PC99", FQDN: "pc99.lan", Enabled: boolp(true)},
		collector.FoundDirectoryObject{DN: "CN=OLD,DC=x", CN: "OLD", FQDN: "old.lan", Enabled: boolp(false)},
	))
	if st.DirNew != 4 {
		t.Errorf("attesi 4 oggetti nuovi: %+v", st)
	}
	ingest(t, s, "ldap", dirResult("ipa", "freeipa",
		collector.FoundDirectoryObject{DN: "fqdn=x", FQDN: "nomediverso.lan", MACs: []string{"BC:24:11:AA:BB:CC"}}))

	rs, err := s.Reconcile(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Linked != 3 {
		t.Errorf("attesi 3 collegamenti (DNS, nome breve, MAC), %+v", rs)
	}
	got := openFindings(t, s)
	if got[RuleDirNotSeen] != 1 || got[RuleDirDisabled] != 1 {
		t.Errorf("finding di directory: %v", got)
	}
	var osName string
	s.DB.QueryRowContext(ctx, s.q(`SELECT COALESCE(os_name, '') FROM asset WHERE display_name = ?`), "db01").Scan(&osName)
	if osName != "Windows Server 2022" {
		t.Errorf("SO dalla directory non applicato: %q", osName)
	}

	// PC99 sparisce dalla directory: oggetto rimosso e finding chiuso.
	st = ingest(t, s, "ldap", dirResult("ad", "ad",
		collector.FoundDirectoryObject{DN: "CN=GALAXY,DC=x", CN: "GALAXY", FQDN: "galaxy.lan", Enabled: boolp(true)},
		collector.FoundDirectoryObject{DN: "CN=DB01,DC=x", CN: "DB01", FQDN: "db01.elixirservices.lan", Enabled: boolp(false)},
		collector.FoundDirectoryObject{DN: "CN=OLD,DC=x", CN: "OLD", FQDN: "old.lan", Enabled: boolp(false)},
	))
	if st.DirRemoved != 1 {
		t.Errorf("atteso 1 oggetto rimosso: %+v", st)
	}
	s.Reconcile(ctx, 7)
	if got := openFindings(t, s); got[RuleDirNotSeen] != 0 {
		t.Errorf("finding non chiuso: %v", got)
	}
}
