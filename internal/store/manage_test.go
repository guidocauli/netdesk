package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/correlate"
	"netdesk/internal/model"
)

func assetByName(t *testing.T, s *Store, name string) *AssetDetail {
	t.Helper()
	rows, err := s.ListAssets(context.Background(), AssetFilter{Status: ""})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Name == name {
			d, err := s.GetAsset(context.Background(), r.ID)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
	}
	return nil
}

func countAssets(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM asset WHERE status <> 'retired'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func lastAction(t *testing.T, s *Store) ActionRow {
	t.Helper()
	a, err := s.ListActions(context.Background(), 1, "")
	if err != nil || len(a) == 0 {
		t.Fatalf("registro: %v %d", err, len(a))
	}
	return a[0]
}

func reconcile(t *testing.T, s *Store) *ReconcileStats {
	t.Helper()
	st, err := s.Reconcile(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestUpdateAsset(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vmAsset(t, "100", "web01", "", "bc:24:11:00:00:01", "10.0.0.5")}})
	a := assetByName(t, s, "web01")

	name := "  web01-produzione\x00\x07 "
	owner := "Gruppo bioinformatica"
	notes := "Galaxy di produzione\nreferente: Guido\r\n"
	if err := s.UpdateAsset(ctx, a.ID, AssetPatch{Name: &name, Owner: &owner, Notes: &notes}, "guido"); err != nil {
		t.Fatal(err)
	}
	d, _ := s.GetAsset(ctx, a.ID)
	if d.Name != "web01-produzione" || !d.NameLocked || d.Owner != owner || d.Notes != "Galaxy di produzione\nreferente: Guido" {
		t.Errorf("dopo la modifica: %q locked=%v owner=%q notes=%q", d.Name, d.NameLocked, d.Owner, d.Notes)
	}
	// La scansione non sovrascrive un nome scelto a mano...
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vmAsset(t, "100", "web01", "", "bc:24:11:00:00:01", "10.0.0.5")}})
	if d, _ := s.GetAsset(ctx, a.ID); d.Name != "web01-produzione" {
		t.Errorf("nome bloccato sovrascritto: %q", d.Name)
	}
	// ...finché non lo si sblocca.
	f := false
	if err := s.UpdateAsset(ctx, a.ID, AssetPatch{NameLocked: &f}, "guido"); err != nil {
		t.Fatal(err)
	}
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vmAsset(t, "100", "web01", "", "bc:24:11:00:00:01", "10.0.0.5")}})
	if d, _ := s.GetAsset(ctx, a.ID); d.Name != "web01" {
		t.Errorf("nome sbloccato non aggiornato: %q", d.Name)
	}
	// Modifiche registrate nello storico dell'asset.
	d, _ = s.GetAsset(ctx, a.ID)
	fields := map[string]bool{}
	for _, c := range d.Changes {
		fields[c.Field] = true
	}
	for _, f := range []string{"display_name", "owner", "notes", "name_locked"} {
		if !fields[f] {
			t.Errorf("storico senza %s: %v", f, fields)
		}
	}
	// Errori di validazione: niente modifiche, ma il tentativo è registrato.
	empty, long, badKind := "   ", strings.Repeat("x", 300), "server"
	for _, p := range []AssetPatch{{Name: &empty}, {Name: &long}, {Kind: &badKind}} {
		err := s.UpdateAsset(ctx, a.ID, p, "guido")
		if !IsInvalid(err) {
			t.Errorf("%+v: atteso errore di validazione, %v", p, err)
		}
		if la := lastAction(t, s); !strings.HasPrefix(la.Result, "errore") || la.Action != ActAssetEdit {
			t.Errorf("tentativo non registrato: %+v", la)
		}
	}
	if err := s.UpdateAsset(ctx, "00000000-0000-0000-0000-000000000000", AssetPatch{Name: &owner}, "guido"); !errors.Is(err, ErrNotFound) {
		t.Errorf("asset inesistente: %v", err)
	}
	if err := s.UpdateAsset(ctx, "x'; DROP TABLE asset; --", AssetPatch{Name: &owner}, "guido"); !errors.Is(err, ErrNotFound) {
		t.Errorf("id non valido: %v", err)
	}
	// Svuotare proprietario e note li rimuove.
	blank := ""
	if err := s.UpdateAsset(ctx, a.ID, AssetPatch{Owner: &blank, Notes: &blank}, "guido"); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.GetAsset(ctx, a.ID); d.Owner != "" || d.Notes != "" {
		t.Errorf("campi non svuotati: %q %q", d.Owner, d.Notes)
	}
	// Patch vuota: nessun errore, nessuna modifica.
	if err := s.UpdateAsset(ctx, a.ID, AssetPatch{}, "guido"); err != nil {
		t.Error(err)
	}
}

func TestConfirmRetireReactivate(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{scanned(t, "10.0.0.99", "00:11:22:33:44:55", "")}})
	reconcile(t, s)
	if openFindings(t, s)[RuleProvisional] != 1 {
		t.Fatal("manca il provvisorio")
	}
	d := assetByName(t, s, "10.0.0.99")
	if d == nil || d.Status != "provisional" {
		t.Fatalf("provvisorio: %+v", d)
	}
	if err := s.ConfirmAsset(ctx, d.ID, "fantasia", "", "guido"); !IsInvalid(err) {
		t.Errorf("tipo non valido accettato: %v", err)
	}
	if err := s.ConfirmAsset(ctx, d.ID, "physical", "stampante-2p", "guido"); err != nil {
		t.Fatal(err)
	}
	c, _ := s.GetAsset(ctx, d.ID)
	if c.Status != "active" || c.Kind != "physical" || c.Name != "stampante-2p" || !c.NameLocked {
		t.Errorf("confermato: %+v", c.AssetRow)
	}
	if err := s.ConfirmAsset(ctx, d.ID, "", "", "guido"); !IsInvalid(err) {
		t.Errorf("seconda conferma accettata: %v", err)
	}
	// La riconciliazione non lo riapre e la scansione successiva lo riconosce.
	reconcile(t, s)
	if openFindings(t, s)[RuleProvisional] != 0 {
		t.Error("provvisorio riaperto dopo la conferma")
	}
	ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{scanned(t, "10.0.0.99", "00:11:22:33:44:55", "")}})
	reconcile(t, s)
	if n := countAssets(t, s); n != 1 {
		t.Errorf("dopo una nuova scansione: %d asset", n)
	}
	if c, _ := s.GetAsset(ctx, d.ID); c.Name != "stampante-2p" || c.Status != "active" {
		t.Errorf("la scansione ha alterato l'asset confermato: %+v", c.AssetRow)
	}

	// Ritiro e riattivazione.
	ingest(t, s, "dns", &collector.Result{Zones: []collector.ZoneSync{{Server: "ns1", Zone: "lan"}}})
	if err := s.RetireAsset(ctx, d.ID, "guido"); err != nil {
		t.Fatal(err)
	}
	if err := s.RetireAsset(ctx, d.ID, "guido"); !IsInvalid(err) {
		t.Errorf("doppio ritiro: %v", err)
	}
	rows, _ := s.ListAssets(ctx, AssetFilter{})
	for _, r := range rows {
		if r.ID == d.ID {
			t.Error("un asset ritirato compare nell'inventario")
		}
	}
	if err := s.ReactivateAsset(ctx, d.ID, "guido"); err != nil {
		t.Fatal(err)
	}
	if c, _ := s.GetAsset(ctx, d.ID); c.Status != "active" {
		t.Errorf("riattivato: %s", c.Status)
	}
	if err := s.ReactivateAsset(ctx, d.ID, "guido"); !IsInvalid(err) {
		t.Errorf("riattivazione di un attivo: %v", err)
	}
	acts, _ := s.ListActions(ctx, 0, "asset:"+d.ID)
	seen := map[string]bool{}
	for _, a := range acts {
		if a.Result == "ok" {
			seen[a.Action] = true
		}
		if a.Actor != "guido" {
			t.Errorf("attore: %q", a.Actor)
		}
	}
	for _, a := range []string{ActAssetConfirm, ActAssetRetire, ActAssetReactivate} {
		if !seen[a] {
			t.Errorf("registro senza %s riuscita: %v", a, seen)
		}
	}
}

// mergeScenario: lo stesso switch letto via SNMP e via Arista, con porte,
// indirizzi, VLAN, un collegamento LLDP, una VM ospitata e un servizio.
func mergeScenario(t *testing.T, s *Store) (snmpID, aristaID string) {
	t.Helper()
	sw := func(ref, mgmt string, vlans ...int) collector.FoundAsset {
		a := swAsset(t, ref, "leaf1", mgmt, "Ethernet1", "Ethernet2")
		a.Interfaces[0].VLANs = pv("access", vlans...)
		a.Interfaces[0].VLANsKnown = true
		for _, v := range vlans {
			a.VLANs = append(a.VLANs, collector.FoundVLAN{ID: v})
		}
		a.VLANsKnown = true
		return a
	}
	ingest(t, s, "snmp", &collector.Result{Assets: []collector.FoundAsset{sw("snmp:lab/leaf1", "10.1.0.1", 10, 20), swAsset(t, "snmp:lab/spine", "spine", "10.1.0.9", "Ethernet9")},
		Links:      []collector.FoundLink{{LocalRef: "snmp:lab/spine", LocalPort: "Ethernet9", RemoteName: "leaf1", RemotePort: "Ethernet1", Method: "lldp"}},
		PolledRefs: []string{"snmp:lab/spine"}})
	ingest(t, s, "arista", &collector.Result{Assets: []collector.FoundAsset{sw("arista:lab/leaf1", "10.1.0.1", 20, 30)}})
	ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{scanned(t, "10.1.0.1", "", "", collector.FoundService{Proto: "tcp", Port: 443, State: "open"})}})
	ingest(t, s, "directory", dirResult("ad", "ad", collector.FoundDirectoryObject{DN: "cn=leaf1,dc=x", CN: "leaf1", FQDN: "leaf1"}))
	rows, _ := s.ListAssets(context.Background(), AssetFilter{Kind: "netdev"})
	for _, r := range rows {
		d, _ := s.GetAsset(context.Background(), r.ID)
		for _, ref := range d.Refs {
			switch ref {
			case "snmp:lab/leaf1":
				snmpID = r.ID
			case "arista:lab/leaf1":
				aristaID = r.ID
			}
		}
	}
	if snmpID == "" || aristaID == "" || snmpID == aristaID {
		t.Fatalf("scenario: %q %q", snmpID, aristaID)
	}
	return
}

func TestMergeAssets(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	// Unione automatica spenta: si prova quella manuale.
	s.Correlation = correlate.Thresholds{Merge: 0.8, Candidate: 0.5, ManualOnly: true}
	snmpID, aristaID := mergeScenario(t, s)
	reconcile(t, s)
	before := countAssets(t, s)
	// Con due "leaf1" la riconciliazione non sa a chi collegare l'oggetto di
	// directory: lo si collega a quello che verrà unito, per vederlo spostare.
	if _, err := s.DB.Exec(s.q(`UPDATE directory_object SET asset_id = ?`), snmpID); err != nil {
		t.Fatal(err)
	}

	if err := s.MergeAssets(ctx, snmpID, snmpID, "guido"); !IsInvalid(err) {
		t.Errorf("unione con sé stesso: %v", err)
	}
	if err := s.MergeAssets(ctx, snmpID, "00000000-0000-0000-0000-000000000000", "guido"); !errors.Is(err, ErrNotFound) {
		t.Errorf("destinazione inesistente: %v", err)
	}
	if err := s.MergeAssets(ctx, snmpID, aristaID, "guido"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAsset(ctx, snmpID); !errors.Is(err, ErrNotFound) {
		t.Errorf("l'asset unito esiste ancora: %v", err)
	}
	if n := countAssets(t, s); n != before-1 {
		t.Errorf("asset: %d, attesi %d", n, before-1)
	}
	d, err := s.GetAsset(ctx, aristaID)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Refs) != 2 {
		t.Errorf("riferimenti: %v", d.Refs)
	}
	// Porte accorpate per nome, indirizzo di gestione non duplicato.
	names := map[string]int{}
	ipCount := map[string]int{}
	for _, f := range d.Interfaces {
		names[f.Name]++
		for _, ip := range f.IPs {
			ipCount[ip]++
		}
	}
	for n, c := range names {
		if c != 1 {
			t.Errorf("interfaccia %s ripetuta %d volte", n, c)
		}
	}
	for ip, c := range ipCount {
		if c != 1 {
			t.Errorf("indirizzo %s ripetuto %d volte", ip, c)
		}
	}
	// VLAN dell'apparato: unione senza doppioni (10, 20, 30).
	if got := len(d.VLANs); got != 3 {
		t.Errorf("VLAN: %+v", d.VLANs)
	}
	// Il collegamento LLDP punta ora all'asset sopravvissuto.
	links, _ := s.ListLinks(ctx, "lldp")
	if len(links) != 1 || links[0].RemoteID != aristaID && links[0].LocalID != aristaID {
		t.Errorf("collegamenti dopo l'unione: %+v", links)
	}
	if d.Directory == nil || len(d.Directory) != 1 {
		t.Errorf("oggetto di directory non spostato: %+v", d.Directory)
	}
	merged := false
	for _, c := range d.Changes {
		if c.Field == "merged" {
			merged = true
		}
	}
	if !merged {
		t.Error("storico senza la voce di unione")
	}
	// Nuove letture delle due sorgenti: restano un asset solo.
	mergeScenario2 := func() {
		ingest(t, s, "snmp", &collector.Result{Assets: []collector.FoundAsset{swAsset(t, "snmp:lab/leaf1", "leaf1", "10.1.0.1", "Ethernet1", "Ethernet2")}})
		ingest(t, s, "arista", &collector.Result{Assets: []collector.FoundAsset{swAsset(t, "arista:lab/leaf1", "leaf1", "10.1.0.1", "Ethernet1", "Ethernet2")}})
	}
	mergeScenario2()
	reconcile(t, s)
	if n := countAssets(t, s); n != before-1 {
		t.Errorf("dopo nuove scansioni: %d asset, attesi %d", n, before-1)
	}
	la := lastAction(t, s)
	if la.Action != ActAssetMerge || la.Result != "ok" || la.Target != "asset:"+aristaID {
		t.Errorf("registro: %+v", la)
	}
}

func TestMergeGuards(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		{Ref: "proxmox:pve07", Kind: "hypervisor", Name: "pve07"},
		vmAsset(t, "100", "vm1", "", "bc:24:11:00:00:01", "10.0.0.5"),
	}})
	vm, host := assetByName(t, s, "vm1"), assetByName(t, s, "pve07")
	if err := s.MergeAssets(ctx, vm.ID, host.ID, "guido"); !IsInvalid(err) {
		t.Errorf("VM unita al suo hypervisor: %v", err)
	}
	if err := s.MergeAssets(ctx, host.ID, vm.ID, "guido"); !IsInvalid(err) {
		t.Errorf("hypervisor unito a una sua VM: %v", err)
	}
	s.RetireAsset(ctx, vm.ID, "guido")
	ingest(t, s, "nmap", &collector.Result{Assets: []collector.FoundAsset{scanned(t, "10.9.9.9", "", "")}})
	p := assetByName(t, s, "10.9.9.9")
	if err := s.MergeAssets(ctx, p.ID, vm.ID, "guido"); !IsInvalid(err) {
		t.Errorf("unione con un ritirato: %v", err)
	}
	// Un provvisorio unito a un asset noto: vince l'identità di quello noto.
	if err := s.ReactivateAsset(ctx, vm.ID, "guido"); err != nil {
		t.Fatal(err)
	}
	if err := s.MergeAssets(ctx, vm.ID, p.ID, "guido"); err != nil {
		t.Fatal(err)
	}
	d, _ := s.GetAsset(ctx, p.ID)
	if d.Status != "active" || d.Kind != "vm" || d.Name != "vm1" || d.HostedOnID != host.ID {
		t.Errorf("provvisorio che assorbe un noto: %+v hosted=%s", d.AssetRow, d.HostedOnID)
	}
}

func TestSplitRef(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	s.Correlation = correlate.Thresholds{Merge: 0.8, Candidate: 0.5, ManualOnly: true}
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vmAsset(t, "100", "app", "", "bc:24:11:00:00:01", "10.0.0.5")}})
	ingest(t, s, "vsphere", &collector.Result{Assets: []collector.FoundAsset{{Ref: "vsphere:vc/vm-7", Kind: "vm", Name: "app",
		Interfaces: []collector.FoundInterface{{Name: "Network adapter 1", MAC: "00:50:56:00:00:07",
			IPs: []collector.FoundIP{{Addr: mustAddr(t, "10.0.7.7"), PrefixLen: 24, Primary: true}}}}}}})
	var px, vs string
	rows, _ := s.ListAssets(ctx, AssetFilter{Kind: "vm"})
	for _, r := range rows {
		d, _ := s.GetAsset(ctx, r.ID)
		if d.Refs[0] == "vsphere:vc/vm-7" {
			vs = r.ID
		} else {
			px = r.ID
		}
	}
	if err := s.MergeAssets(ctx, vs, px, "guido"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SplitRef(ctx, px, "proxmox:nonesiste/1", "guido"); !IsInvalid(err) {
		t.Errorf("riferimento estraneo: %v", err)
	}
	newID, err := s.SplitRef(ctx, px, "vsphere:vc/vm-7", "guido")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SplitRef(ctx, px, "proxmox:pve07/qemu/100", "guido"); !IsInvalid(err) {
		t.Errorf("separare l'unico riferimento: %v", err)
	}
	a, _ := s.GetAsset(ctx, px)
	b, _ := s.GetAsset(ctx, newID)
	if len(a.IPs) != 1 || a.IPs[0] != "10.0.0.5" || len(b.IPs) != 1 || b.IPs[0] != "10.0.7.7" {
		t.Errorf("indirizzi dopo la separazione: %v / %v", a.IPs, b.IPs)
	}
	// La sorgente separata aggiorna il nuovo asset, e i due non si riuniscono.
	s.Correlation = correlate.DefaultThresholds
	ingest(t, s, "vsphere", &collector.Result{Assets: []collector.FoundAsset{{Ref: "vsphere:vc/vm-7", Kind: "vm", Name: "app",
		Interfaces: []collector.FoundInterface{{Name: "Network adapter 1", MAC: "bc:24:11:00:00:01", // stesso MAC, per provocare
			IPs: []collector.FoundIP{{Addr: mustAddr(t, "10.0.7.7"), PrefixLen: 24, Primary: true}}}}}}})
	st := reconcile(t, s)
	if st.Merged != 0 || countAssets(t, s) != 2 {
		t.Errorf("riuniti dopo la separazione: merged=%d asset=%d", st.Merged, countAssets(t, s))
	}
	if openFindings(t, s)[RuleDuplicate] != 0 {
		t.Error("proposti come doppioni dopo la separazione")
	}
}

func TestCorrelationInReconcile(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	// Stessa VM vista da vSphere e da Proxmox (migrata): stesso MAC globale e
	// stesso nome DNS → unione automatica.
	ingest(t, s, "vsphere", &collector.Result{Assets: []collector.FoundAsset{{Ref: "vsphere:vc/vm-1", Kind: "vm", Name: "db01",
		Interfaces: []collector.FoundInterface{{Name: "nic1", MAC: "00:50:56:aa:00:01",
			IPs: []collector.FoundIP{{Addr: mustAddr(t, "10.2.0.1"), PrefixLen: 24, Primary: true}}}}}}})
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vmAsset(t, "300", "db01-new", "", "00:50:56:aa:00:01", "10.2.0.2")}})
	// Due asset con lo stesso MAC globale ma senza altre prove → proposta.
	ingest(t, s, "snmp", &collector.Result{Assets: []collector.FoundAsset{{Ref: "snmp:lab/x1", Kind: "physical", Name: "x1",
		Interfaces: []collector.FoundInterface{{Name: "eth0", MAC: "00:1b:21:00:00:01"}}}}})
	ingest(t, s, "dhcp", &collector.Result{Assets: []collector.FoundAsset{{Ref: "dhcp:kea/00:1b:21:00:00:01", Kind: "physical", Name: "x1-dhcp",
		Interfaces: []collector.FoundInterface{{MAC: "00:1b:21:00:00:01"}}}}})
	// VRRP condiviso fra due router: niente.
	for _, r := range []string{"r1", "r2"} {
		ingest(t, s, "snmp", &collector.Result{Assets: []collector.FoundAsset{{Ref: "snmp:lab/" + r, Kind: "netdev", Name: r,
			Interfaces: []collector.FoundInterface{{Name: "vrrp1", MAC: "00:00:5e:00:01:0a"}}}}})
	}
	// Stesso inventario (due VM Proxmox clonate con MAC e nome uguali): solo proposta.
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{
		{Ref: "proxmox:pvez/qemu/1", Kind: "vm", Name: "clone.lan", Interfaces: []collector.FoundInterface{{Name: "eth0", MAC: "00:50:56:bb:00:01"}}},
		{Ref: "proxmox:pvez/qemu/2", Kind: "vm", Name: "clone.lan", Interfaces: []collector.FoundInterface{{Name: "eth0", MAC: "00:50:56:bb:00:01"}}},
	}})
	ingest(t, s, "dns", &collector.Result{Zones: []collector.ZoneSync{{Server: "ns1", Zone: "lan"}},
		DNSRecords: []collector.FoundDNSRecord{dnsRec("lan", "db01.lan.", "A", "10.2.0.1"), dnsRec("lan", "db01.lan.", "A", "10.2.0.2")}})
	before := countAssets(t, s)
	st := reconcile(t, s)
	if st.Merged != 1 {
		t.Errorf("unioni automatiche: %d, attesa 1", st.Merged)
	}
	if n := countAssets(t, s); n != before-1 {
		t.Errorf("asset: %d, attesi %d", n, before-1)
	}
	la := lastAction(t, s)
	if la.Action != ActAssetAutoMerge || la.Actor != "riconciliazione" {
		t.Errorf("registro dell'unione automatica: %+v", la)
	}
	db := assetByName(t, s, "db01")
	if db == nil || len(db.Refs) != 2 || len(db.IPs) != 2 {
		t.Fatalf("db01 unito: %+v", db)
	}
	dups, _ := s.ListFindings(ctx, FindingFilter{Rule: RuleDuplicate})
	if len(dups) != 2 {
		for _, d := range dups {
			t.Logf("%s %s", d.Subject, d.Detail)
		}
		t.Fatalf("proposte: %d, attese 2 (x1, cloni)", len(dups))
	}
	// Le proposte compaiono nella scheda di entrambi gli asset.
	x1 := assetByName(t, s, "x1")
	found := false
	for _, f := range x1.FindingList {
		if f.Rule == RuleDuplicate {
			found = true
		}
	}
	if !found {
		t.Error("proposta assente dalla scheda dell'asset")
	}
	// "Sono distinti": la proposta si chiude e non torna.
	var pairA, pairB string
	for _, d := range dups {
		if strings.Contains(string(d.Detail), "x1-dhcp") {
			ids := strings.Split(strings.TrimPrefix(d.Subject, "pair:"), ",")
			pairA, pairB = ids[0], ids[1]
		}
	}
	if err := s.MarkDistinct(ctx, pairA, pairB, "guido"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDistinct(ctx, pairA, pairA, "guido"); !IsInvalid(err) {
		t.Errorf("distinto da sé: %v", err)
	}
	reconcile(t, s)
	if dups, _ := s.ListFindings(ctx, FindingFilter{Rule: RuleDuplicate}); len(dups) != 1 {
		t.Errorf("dopo 'distinti': %d proposte", len(dups))
	}
	// Una seconda riconciliazione non cambia nulla (idempotente).
	n := countAssets(t, s)
	if st := reconcile(t, s); st.Merged != 0 || countAssets(t, s) != n {
		t.Errorf("seconda riconciliazione: %+v", st)
	}
	// Con manual_only anche le coppie sicure sono solo proposte.
	s2 := openTest(t)
	s2.Correlation = correlate.Thresholds{Merge: 0.8, Candidate: 0.5, ManualOnly: true}
	ingest(t, s2, "vsphere", &collector.Result{Assets: []collector.FoundAsset{{Ref: "vsphere:vc/vm-1", Kind: "vm", Name: "db01.lan",
		Interfaces: []collector.FoundInterface{{Name: "nic1", MAC: "00:50:56:aa:00:01"}}}}})
	ingest(t, s2, "proxmox", &collector.Result{Assets: []collector.FoundAsset{{Ref: "proxmox:p/qemu/1", Kind: "vm", Name: "db01.lan",
		Interfaces: []collector.FoundInterface{{Name: "eth0", MAC: "00:50:56:aa:00:01"}}}}})
	if st := reconcile(t, s2); st.Merged != 0 || openFindings(t, s2)[RuleDuplicate] != 1 {
		t.Errorf("manual_only: merged=%d proposte=%d", st.Merged, openFindings(t, s2)[RuleDuplicate])
	}
}

func TestIgnoredMAC(t *testing.T) {
	for m, want := range map[string]bool{
		"00:00:5e:00:01:0a": true, "00:00:5e:00:02:01": true, "00:00:0c:07:ac:01": true, "00:00:0c:9f:f0:01": true,
		"01:00:5e:00:00:01": true, "33:33:00:00:00:01": true, "ff:ff:ff:ff:ff:ff": true, "00:00:00:00:00:00": true,
		"": true, "zz": true, "00:50:56:aa:00:01": false, "bc:24:11:00:00:01": false, "02:42:ac:11:00:02": false,
	} {
		if ignoredMAC(m) != want {
			t.Errorf("%s: %v", m, !want)
		}
	}
}

func TestAckFinding(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "dns", &collector.Result{Zones: []collector.ZoneSync{{Server: "ns1", Zone: "lan"}},
		DNSRecords: []collector.FoundDNSRecord{dnsRec("lan", "old.lan.", "A", "10.66.0.1"), dnsRec("lan", "old2.lan.", "A", "10.66.0.2")}})
	reconcile(t, s)
	open, _ := s.ListFindings(ctx, FindingFilter{})
	if len(open) != 2 {
		t.Fatalf("aperte: %d", len(open))
	}
	id := open[0].ID
	if err := s.AckFinding(ctx, id, "  ", nil, "guido"); !IsInvalid(err) {
		t.Errorf("accettazione senza nota: %v", err)
	}
	past := time.Now().Add(-time.Hour)
	if err := s.AckFinding(ctx, id, "ok", &past, "guido"); !IsInvalid(err) {
		t.Errorf("scadenza nel passato: %v", err)
	}
	if err := s.AckFinding(ctx, "00000000-0000-0000-0000-000000000000", "ok", nil, "guido"); !errors.Is(err, ErrNotFound) {
		t.Errorf("incongruenza inesistente: %v", err)
	}
	if err := s.AckFinding(ctx, id, "record mantenuto per il failover", nil, "guido"); err != nil {
		t.Fatal(err)
	}
	check := func(wantOpen, wantAcc int) {
		t.Helper()
		o, _ := s.ListFindings(ctx, FindingFilter{})
		a, _ := s.ListFindings(ctx, FindingFilter{State: FindingsAccepted})
		act, _ := s.ListFindings(ctx, FindingFilter{State: FindingsActive})
		sum, _ := s.Summary(ctx)
		if len(o) != wantOpen || len(a) != wantAcc || len(act) != wantOpen+wantAcc || sum.FindingsByRule[RuleDNSOrphan] != wantOpen {
			t.Errorf("aperte %d (att. %d), accettate %d (att. %d), attive %d, riepilogo %d",
				len(o), wantOpen, len(a), wantAcc, len(act), sum.FindingsByRule[RuleDNSOrphan])
		}
	}
	check(1, 1)
	acc, _ := s.ListFindings(ctx, FindingFilter{State: FindingsAccepted})
	if !acc[0].Accepted || acc[0].AckBy != "guido" || acc[0].AckNote == "" || acc[0].AckAt == nil {
		t.Errorf("dati dell'accettazione: %+v", acc[0])
	}
	// La riconciliazione la tiene accettata (non la chiude né la duplica).
	reconcile(t, s)
	check(1, 1)
	// Revoca.
	if err := s.UnackFinding(ctx, id, "guido"); err != nil {
		t.Fatal(err)
	}
	if err := s.UnackFinding(ctx, id, "guido"); !IsInvalid(err) {
		t.Errorf("revoca doppia: %v", err)
	}
	check(2, 0)
	// Scadenza: passata la data torna aperta da sola.
	soon := time.Now().Add(time.Hour)
	if err := s.AckFinding(ctx, id, "fino alla migrazione", &soon, "guido"); err != nil {
		t.Fatal(err)
	}
	check(1, 1)
	if _, err := s.DB.Exec(s.q(`UPDATE finding SET ack_until = ? WHERE id = ?`), s.D.TimeArg(time.Now().Add(-time.Minute).UTC()), id); err != nil {
		t.Fatal(err)
	}
	check(2, 0)
	// Quando la condizione sparisce l'incongruenza si chiude; accettarla dopo non ha senso.
	if err := s.AckFinding(ctx, id, "di nuovo", nil, "guido"); err != nil {
		t.Fatal(err)
	}
	ingest(t, s, "dns", &collector.Result{Zones: []collector.ZoneSync{{Server: "ns1", Zone: "lan"}}})
	reconcile(t, s)
	check(0, 0)
	if err := s.AckFinding(ctx, id, "tardi", nil, "guido"); !IsInvalid(err) {
		t.Errorf("accettazione di una chiusa: %v", err)
	}
	if _, err := s.ListFindings(ctx, FindingFilter{State: "boh"}); !IsInvalid(err) {
		t.Errorf("stato non valido: %v", err)
	}
}

func TestNetworksManage(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vmAsset(t, "100", "a", "", "bc:24:11:00:00:01", "10.5.0.10", "10.5.0.200")}})
	ipsIn := func(cidr string) int {
		t.Helper()
		nets, err := s.ListNetworks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nets {
			if n.CIDR == cidr {
				return n.IPs
			}
		}
		return -1
	}
	id24, err := s.AddNetwork(ctx, NetworkInput{CIDR: "10.5.0.0/24", VLANID: 50, Name: "servizi", Gateway: "10.5.0.1"}, "guido")
	if err != nil {
		t.Fatal(err)
	}
	if n := ipsIn("10.5.0.0/24"); n != 2 {
		t.Errorf("indirizzi nella /24: %d", n)
	}
	// Una rete più specifica prende gli indirizzi che contiene.
	id25, err := s.AddNetwork(ctx, NetworkInput{CIDR: "10.5.0.128/25"}, "guido")
	if err != nil {
		t.Fatal(err)
	}
	if ipsIn("10.5.0.0/24") != 1 || ipsIn("10.5.0.128/25") != 1 {
		t.Errorf("dopo la /25: /24=%d /25=%d", ipsIn("10.5.0.0/24"), ipsIn("10.5.0.128/25"))
	}
	// Il filtro per VLAN degli indirizzi segue la rete.
	if rows, _ := s.ListIPs(ctx, model.IPFilter{VLAN: 50}); len(rows) != 1 {
		t.Errorf("indirizzi della VLAN 50: %d", len(rows))
	}
	if err := s.DeleteNetwork(ctx, id25, "guido"); err != nil {
		t.Fatal(err)
	}
	// Creazione ed eliminazione hanno lo stesso soggetto nel registro.
	if h, _ := s.ListActions(ctx, 0, "network:"+id25); len(h) != 2 || h[1].Action != ActNetworkAdd {
		t.Errorf("storia della rete: %+v", h)
	}
	if ipsIn("10.5.0.0/24") != 2 {
		t.Errorf("dopo l'eliminazione della /25: %d", ipsIn("10.5.0.0/24"))
	}
	if _, err := s.AddNetwork(ctx, NetworkInput{CIDR: "10.8.0.7/24"}, "guido"); !IsInvalid(err) || !strings.Contains(err.Error(), "indirizzo di rete") {
		t.Errorf("bit di host: %v", err)
	}
	if _, err := s.AddNetwork(ctx, NetworkInput{CIDR: "2001:db8:9::1/64"}, "guido"); !IsInvalid(err) || !strings.Contains(err.Error(), "indirizzo di rete") {
		t.Errorf("bit di host IPv6: %v", err)
	}
	if _, err := s.AddNetwork(ctx, NetworkInput{CIDR: "10.5.0.0/24"}, "guido"); !IsInvalid(err) || !strings.Contains(err.Error(), "esiste già") {
		t.Errorf("rete doppia: %v", err)
	}
	for _, in := range []NetworkInput{
		{CIDR: "boh"}, // non valida
		{CIDR: "10.6.0.0/24", Gateway: "10.7.0.1"}, // gateway fuori
		{CIDR: "10.6.0.0/24", VLANID: 5000},        // VLAN fuori intervallo
		{CIDR: "10.6.0.0/24", VNI: 99999999},       // VNI fuori intervallo
		{CIDR: "10.6.0.0/24", Name: strings.Repeat("n", 300)},
	} {
		if _, err := s.AddNetwork(ctx, in, "guido"); !IsInvalid(err) {
			t.Errorf("%+v: atteso errore di validazione, %v", in, err)
		}
	}
	if _, err := s.AddNetwork(ctx, NetworkInput{CIDR: "2001:db8:5::/64", Gateway: "2001:db8:5::1"}, "guido"); err != nil {
		t.Errorf("rete IPv6: %v", err)
	}
	if err := s.UpdateNetwork(ctx, id24, NetworkInput{Name: "servizi interni", VLANID: 51, Site: "Bari", Gateway: "10.5.0.254"}, "guido"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateNetwork(ctx, id24, NetworkInput{CIDR: "10.5.0.0/23"}, "guido"); !IsInvalid(err) {
		t.Errorf("cambio di CIDR: %v", err)
	}
	if err := s.UpdateNetwork(ctx, id24, NetworkInput{Gateway: "10.9.9.9"}, "guido"); !IsInvalid(err) {
		t.Errorf("gateway fuori rete in modifica: %v", err)
	}
	nets, _ := s.ListNetworks(ctx)
	var got NetworkRow
	for _, n := range nets {
		if n.ID == id24 {
			got = n
		}
	}
	if got.Name != "servizi interni" || got.VLANID != 51 || got.Site != "Bari" || got.Gateway != "10.5.0.254" || got.Origin != OriginManual {
		t.Errorf("rete modificata: %+v", got)
	}
	if nets[0].Family != 4 || nets[len(nets)-1].Family != 6 {
		t.Errorf("ordine: prima IPv4 poi IPv6: %+v", nets)
	}
	// Le reti importate non si eliminano da qui.
	ingest(t, s, "opnsense", &collector.Result{Networks: []collector.FoundNetwork{{CIDR: "192.168.9.0/24", Name: "lan"}}})
	for _, n := range func() []NetworkRow { n, _ := s.ListNetworks(ctx); return n }() {
		if n.CIDR == "192.168.9.0/24" {
			if err := s.DeleteNetwork(ctx, n.ID, "guido"); !IsInvalid(err) {
				t.Errorf("eliminazione di una rete importata: %v", err)
			}
		}
	}
	if err := s.DeleteNetwork(ctx, "nonuuid", "guido"); !errors.Is(err, ErrNotFound) {
		t.Errorf("rete inesistente: %v", err)
	}
}

func TestActionLog(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{vmAsset(t, "100", "a", "", "bc:24:11:00:00:01", "10.5.0.10")}})
	a := assetByName(t, s, "a")
	n := "b"
	s.UpdateAsset(ctx, a.ID, AssetPatch{Name: &n}, "gui:guido\x1b[31m\n")
	s.UpdateAsset(ctx, a.ID, AssetPatch{Kind: &n}, "")
	acts, err := s.ListActions(ctx, 10, "")
	if err != nil || len(acts) != 2 {
		t.Fatalf("registro: %v %d", err, len(acts))
	}
	if acts[0].Actor != "sconosciuto" || !strings.HasPrefix(acts[0].Result, "errore") {
		t.Errorf("voce più recente: %+v", acts[0])
	}
	var req map[string]string
	json.Unmarshal(acts[1].Request, &req)
	if acts[1].Actor != "gui:guido[31m" || acts[1].Result != "ok" || req["name"] != "b" {
		t.Errorf("voce riuscita: %+v (%s)", acts[1], acts[1].Request)
	}
	// Un NUL nella richiesta non deve far fallire l'azione (PostgreSQL e JSONB).
	nul := "c\x00d"
	if err := s.UpdateAsset(ctx, a.ID, AssetPatch{Name: &nul}, "guido"); err != nil {
		t.Errorf("nome con NUL: %v", err)
	}
	if d, _ := s.GetAsset(ctx, a.ID); d.Name != "cd" {
		t.Errorf("nome con NUL: %q", d.Name)
	}
	if only, _ := s.ListActions(ctx, 10, "asset:nessuno"); len(only) != 0 {
		t.Errorf("filtro per soggetto: %d", len(only))
	}
}
