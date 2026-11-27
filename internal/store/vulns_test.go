package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/vuln"
)

func sshHost(t *testing.T, ref, name, ip, mac string, pkgs ...collector.FoundPackage) collector.FoundAsset {
	return collector.FoundAsset{Ref: ref, Kind: "vm", Name: name, OSName: "Debian GNU/Linux 12 (bookworm)", OSVersion: "12",
		Interfaces: []collector.FoundInterface{{Name: "ens18", MAC: mac, IPs: []collector.FoundIP{{Addr: mustAddr(t, ip), PrefixLen: 24, Primary: true}}}},
		Packages:   pkgs, PackagesKnown: true, Ecosystem: "Debian:12"}
}

func deb(name, ver, src, srcVer string) collector.FoundPackage {
	return collector.FoundPackage{Name: name, Arch: "amd64", Version: ver, Source: src, SourceVersion: srcVer}
}

func adv(id, sev string, score float64, cves []string, r ...vuln.Event) *vuln.Advisory {
	return &vuln.Advisory{ID: id, Severity: sev, Score: score, CVEs: cves, Summary: "prova " + id, Ranges: [][]vuln.Event{r}}
}

func testIndex() *vuln.Index {
	return &vuln.Index{Ecosystems: map[string]*vuln.EcoIndex{"Debian:12": {Updated: time.Now(), Packages: map[string][]*vuln.Advisory{
		"openssh": {adv("CVE-2024-6387", vuln.SevHigh, 8.1, []string{"CVE-2024-6387"}, vuln.Event{Introduced: "0"}, vuln.Event{Fixed: "1:9.2p1-2+deb12u3"})},
		"linux": {adv("DSA-5782-1", vuln.SevCritical, 0, []string{"CVE-2024-1", "CVE-2024-2"}, vuln.Event{Introduced: "0"}, vuln.Event{Fixed: "6.1.112-1"}),
			adv("CVE-2024-2", vuln.SevMedium, 5.5, []string{"CVE-2024-2"}, vuln.Event{Introduced: "0"}, vuln.Event{Fixed: "6.1.115-1"})},
		"foo": {adv("CVE-2023-0001", vuln.SevNegligible, 0, []string{"CVE-2023-0001"}, vuln.Event{Introduced: "0"})},
		"bar": {adv("CVE-2023-0002", vuln.SevMedium, 0, []string{"CVE-2023-0002"}, vuln.Event{Introduced: "0"})},
	}}}}
}

func vulnFinding(t *testing.T, s *Store, assetID, pkg string) *FindingRow {
	t.Helper()
	all, err := s.ListFindings(context.Background(), FindingFilter{State: FindingsActive, Rule: RuleVulnerable})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range all {
		if f.Subject == vulnSubject(assetID, pkg) {
			return &f
		}
	}
	return nil
}

func checkAndReconcile(t *testing.T, s *Store, idx *vuln.Index) *VulnCheckStats {
	t.Helper()
	st, err := s.CheckVulns(context.Background(), idx, "test")
	if err != nil {
		t.Fatal(err)
	}
	reconcile(t, s)
	return st
}

func TestPackagesAndVulns(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	pk := []collector.FoundPackage{
		deb("openssh-server", "1:9.2p1-2+deb12u2", "openssh", "1:9.2p1-2+deb12u2"),
		deb("openssh-client", "1:9.2p1-2+deb12u2", "openssh", "1:9.2p1-2+deb12u2"),
		deb("linux-image-6.1.0-25-amd64", "6.1.106-3", "linux-signed-amd64", "6.1.106-3"),
		deb("linux-kbuild", "6.1.106-3", "linux", "6.1.106-3"),
		deb("foo", "1.0", "foo", "1.0"), deb("bar", "2.0", "bar", "2.0"),
		deb("bar", "2.0", "bar", "2.0"), // doppione: ignorato
	}
	st := ingest(t, s, "ssh", &collector.Result{Assets: []collector.FoundAsset{sshHost(t, "ssh:lab/galaxy", "galaxy", "10.0.0.5", "bc:24:11:00:00:05", pk...)}})
	if st.Packages != 6 || st.PackagesChanged != 0 {
		t.Fatalf("primo inventario: %+v", st)
	}
	a := assetByName(t, s, "galaxy")
	pl, err := s.ListPackages(ctx, a.ID)
	if err != nil || len(pl.Packages) != 6 || pl.Ecosystem != "Debian:12" || pl.Ref != "ssh:lab/galaxy" || pl.Seen == nil || len(pl.Changes) != 0 {
		t.Fatalf("pacchetti: %+v %v", pl, err)
	}

	cs := checkAndReconcile(t, s, testIndex())
	// openssh (sorgente, una volta sola), linux (2), foo, bar.
	if cs.Assets != 1 || cs.Matches != 5 || cs.Fixable != 3 || cs.BySeverity[vuln.SevCritical] != 1 || len(cs.MissingDB) != 0 {
		t.Fatalf("controllo: %+v", cs)
	}
	f := vulnFinding(t, s, a.ID, "openssh")
	if d := detailOf(t, f); f.Severity != SeverityWarning || d["fixed"] != "1:9.2p1-2+deb12u3" || d["score"] != 8.1 {
		t.Fatalf("openssh: %+v %v", f, d)
	}
	k := vulnFinding(t, s, a.ID, "linux")
	if d := detailOf(t, k); k.Severity != SeverityCritical || d["fixed"] != "6.1.115-1" || d["count"] != 2.0 {
		t.Fatalf("linux: %+v %v", k, d)
	}
	if vulnFinding(t, s, a.ID, "foo") != nil || vulnFinding(t, s, a.ID, "bar") != nil {
		t.Error("trascurabili o senza correzione segnalate")
	}
	// Con include_unfixed la vulnerabilità senza correzione diventa un finding, la trascurabile no.
	s.Vulns.IncludeUnfixed = true
	reconcile(t, s)
	if vulnFinding(t, s, a.ID, "bar") == nil || vulnFinding(t, s, a.ID, "foo") != nil {
		t.Error("include_unfixed")
	}
	s.Vulns = VulnPolicy{MinSeverity: vuln.SevCritical}
	reconcile(t, s)
	if vulnFinding(t, s, a.ID, "openssh") != nil || vulnFinding(t, s, a.ID, "linux") == nil {
		t.Error("min_severity critical")
	}
	s.Vulns = VulnPolicy{}
	reconcile(t, s)
	f = vulnFinding(t, s, a.ID, "openssh")

	// Viste: inventario, dettaglio, riepilogo, elenco.
	a = assetByName(t, s, "galaxy")
	if a.Vulns != 2 || a.VulnsCritical != 1 || a.Findings != 0 {
		t.Errorf("dettaglio: vulns %d critiche %d findings %d", a.Vulns, a.VulnsCritical, a.Findings)
	}
	rows, _ := s.ListAssets(ctx, AssetFilter{})
	for _, r := range rows {
		if r.ID == a.ID && (r.Vulns != 2 || r.VulnsCritical != 1) {
			t.Errorf("inventario: %+v", r)
		}
	}
	sum, err := s.Summary(ctx)
	if err != nil || sum.VulnsBySev[SeverityCritical] != 1 || sum.VulnsBySev[SeverityWarning] != 1 || sum.AssetsVulnerable != 1 ||
		sum.PackagesAssets != 1 || sum.LastVulnCheck == nil || sum.FindingsBySev[SeverityCritical] != 0 {
		t.Errorf("riepilogo: %+v %v", sum, err)
	}
	vl, err := s.ListVulns(ctx, VulnFilter{})
	if err != nil || len(vl) != 5 || vl[0].Severity != vuln.SevCritical || !vl[0].Reported || vl[len(vl)-1].Severity != vuln.SevNegligible || vl[len(vl)-1].Reported {
		t.Fatalf("elenco: %+v %v", vl, err)
	}
	if vl, _ := s.ListVulns(ctx, VulnFilter{FixableOnly: true, MinSeverity: vuln.SevHigh}); len(vl) != 2 {
		t.Errorf("filtro: %d", len(vl))
	}
	if vl, _ := s.ListVulns(ctx, VulnFilter{Query: "cve-2024-6387"}); len(vl) != 1 || vl[0].Package != "openssh" {
		t.Errorf("ricerca: %+v", vl)
	}
	if _, err := s.ListVulns(ctx, VulnFilter{MinSeverity: "grave"}); !IsInvalid(err) {
		t.Errorf("gravità non valida: %v", err)
	}
	firstSeen := map[string]time.Time{}
	for _, v := range vl {
		firstSeen[v.ID] = v.FirstSeen
	}

	// Accettazione: resta finché non compaiono vulnerabilità nuove sullo stesso pacchetto.
	if err := s.AckFinding(ctx, f.ID, "aggiornamento in finestra di manutenzione", nil, "guido"); err != nil {
		t.Fatal(err)
	}
	checkAndReconcile(t, s, testIndex())
	if f2 := vulnFinding(t, s, a.ID, "openssh"); f2 == nil || !f2.Accepted {
		t.Fatalf("accettazione persa senza novità: %+v", f2)
	}
	idx := testIndex()
	idx.Ecosystems["Debian:12"].Packages["openssh"] = append(idx.Ecosystems["Debian:12"].Packages["openssh"],
		adv("CVE-2024-9999", vuln.SevHigh, 7.5, []string{"CVE-2024-9999"}, vuln.Event{Introduced: "0"}, vuln.Event{Fixed: "1:9.2p1-2+deb12u4"}))
	time.Sleep(10 * time.Millisecond)
	checkAndReconcile(t, s, idx)
	f2 := vulnFinding(t, s, a.ID, "openssh")
	if f2 == nil || f2.Accepted || f2.ID != f.ID || !strings.Contains(string(f2.Detail), "CVE-2024-9999") {
		t.Fatalf("nuova vulnerabilità: accettazione non revocata: %+v", f2)
	}
	if la := lastActionFor(t, s, "finding:"+f.ID); la.Action != ActFindingUnack || la.Actor != "riconciliazione" {
		t.Errorf("revoca non registrata: %+v", la)
	}
	vl, _ = s.ListVulns(ctx, VulnFilter{AssetID: a.ID, Query: "openssh"})
	for _, v := range vl {
		if v.ID == "CVE-2024-6387" && !v.FirstSeen.Equal(firstSeen[v.ID]) {
			t.Errorf("prima rilevazione cambiata: %v -> %v", firstSeen[v.ID], v.FirstSeen)
		}
	}

	// Aggiornamento dei pacchetti: storico e chiusura del finding.
	pk[0] = deb("openssh-server", "1:9.2p1-2+deb12u4", "openssh", "1:9.2p1-2+deb12u4")
	pk[1] = deb("openssh-client", "1:9.2p1-2+deb12u4", "openssh", "1:9.2p1-2+deb12u4")
	pk = append(pk[:4], pk[5]) // foo rimosso
	st = ingest(t, s, "ssh", &collector.Result{Assets: []collector.FoundAsset{sshHost(t, "ssh:lab/galaxy", "galaxy", "10.0.0.5", "bc:24:11:00:00:05", pk...)}})
	if st.PackagesChanged != 3 {
		t.Errorf("variazioni: %+v", st)
	}
	pl, _ = s.ListPackages(ctx, a.ID)
	if len(pl.Packages) != 5 || len(pl.Changes) != 3 {
		t.Fatalf("storico: %+v", pl)
	}
	for _, c := range pl.Changes {
		if c.Field == "package:openssh-server:amd64" && (c.Old != "1:9.2p1-2+deb12u2" || c.New != "1:9.2p1-2+deb12u4") {
			t.Errorf("aggiornamento: %+v", c)
		}
		if c.Field == "package:foo:amd64" && (c.Old != "1.0" || c.New != "") {
			t.Errorf("rimozione: %+v", c)
		}
	}
	if d := assetByName(t, s, "galaxy"); len(d.Changes) != 0 {
		t.Errorf("lo storico dell'asset contiene i pacchetti: %+v", d.Changes)
	}
	checkAndReconcile(t, s, idx)
	if vulnFinding(t, s, a.ID, "openssh") != nil {
		t.Error("finding di openssh non chiuso dopo l'aggiornamento")
	}
	if checks, _ := s.ListVulnChecks(ctx, 10); len(checks) != 4 || checks[0].Actor != "test" || len(checks[0].Detail) == 0 {
		t.Errorf("storico dei controlli: %+v", checks)
	}

	// Ecosistema senza database: segnalato, nessuna corrispondenza cancellata per errore.
	cs, _ = s.CheckVulns(ctx, &vuln.Index{Ecosystems: map[string]*vuln.EcoIndex{}}, "test")
	if len(cs.MissingDB) != 1 || cs.MissingDB[0] != "Debian:12" || cs.Assets != 0 {
		t.Errorf("database mancante: %+v", cs)
	}
	if vl, _ := s.ListVulns(ctx, VulnFilter{AssetID: a.ID}); len(vl) == 0 {
		t.Error("corrispondenze cancellate senza database")
	}

	// Ritiro: finding chiusi subito, corrispondenze tolte al controllo successivo.
	if err := s.RetireAsset(ctx, a.ID, "guido"); err != nil {
		t.Fatal(err)
	}
	if vulnFinding(t, s, a.ID, "linux") != nil {
		t.Error("finding di un asset ritirato")
	}
	checkAndReconcile(t, s, idx)
	if vl, _ := s.ListVulns(ctx, VulnFilter{}); len(vl) != 0 {
		t.Errorf("vulnerabilità di un asset ritirato: %d", len(vl))
	}
	var n int
	s.DB.QueryRow(`SELECT COUNT(*) FROM vuln_match`).Scan(&n)
	if n != 0 {
		t.Errorf("%d corrispondenze rimaste", n)
	}
}

func detailOf(t *testing.T, f *FindingRow) map[string]any {
	t.Helper()
	if f == nil {
		t.Fatal("finding mancante")
	}
	var d map[string]any
	if err := json.Unmarshal(f.Detail, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func lastActionFor(t *testing.T, s *Store, target string) ActionRow {
	t.Helper()
	l, err := s.ListActions(context.Background(), 1, target)
	if err != nil || len(l) == 0 {
		t.Fatalf("registro %s: %v", target, err)
	}
	return l[0]
}

func TestVulnsMergeSplit(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	s.Correlation.ManualOnly = true
	pk := []collector.FoundPackage{deb("openssh-server", "1:9.2p1-2+deb12u2", "openssh", "1:9.2p1-2+deb12u2")}
	ingest(t, s, "ssh", &collector.Result{Assets: []collector.FoundAsset{sshHost(t, "ssh:lab/10.0.0.5", "galaxy.lan", "10.0.0.5", "bc:24:11:00:00:05", pk...)}})
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{{Ref: "proxmox:pve/qemu/101", Kind: "vm", Name: "galaxy",
		Interfaces: []collector.FoundInterface{{Name: "net0", MAC: "bc:24:11:00:00:05"}}}}})
	sshA, pveA := assetByName(t, s, "galaxy.lan"), assetByName(t, s, "galaxy")
	if sshA == nil || pveA == nil || sshA.ID == pveA.ID {
		t.Fatal("scenario")
	}
	checkAndReconcile(t, s, testIndex())
	f := vulnFinding(t, s, sshA.ID, "openssh")
	if f == nil {
		t.Fatal("finding mancante")
	}
	if err := s.AckFinding(ctx, f.ID, "rischio accettato", nil, "guido"); err != nil {
		t.Fatal(err)
	}
	// L'asset SSH confluisce nella VM: pacchetti, corrispondenze e finding (con l'accettazione) la seguono.
	if err := s.MergeAssets(ctx, sshA.ID, pveA.ID, "guido"); err != nil {
		t.Fatal(err)
	}
	pl, err := s.ListPackages(ctx, pveA.ID)
	if err != nil || len(pl.Packages) != 1 || pl.Ref != "ssh:lab/10.0.0.5" || pl.Ecosystem != "Debian:12" {
		t.Fatalf("pacchetti dopo l'unione: %+v %v", pl, err)
	}
	if f2 := vulnFinding(t, s, pveA.ID, "openssh"); f2 == nil || f2.ID != f.ID || !f2.Accepted {
		t.Fatalf("finding dopo l'unione: %+v", f2)
	}
	checkAndReconcile(t, s, testIndex())
	if f2 := vulnFinding(t, s, pveA.ID, "openssh"); f2 == nil || f2.ID != f.ID || !f2.Accepted {
		t.Fatalf("finding dopo il controllo: %+v", f2)
	}
	// La separazione del riferimento SSH riporta i pacchetti sul nuovo asset.
	newID, err := s.SplitRef(ctx, pveA.ID, "ssh:lab/10.0.0.5", "guido")
	if err != nil {
		t.Fatal(err)
	}
	if pl, _ := s.ListPackages(ctx, pveA.ID); len(pl.Packages) != 0 || pl.Ecosystem != "" {
		t.Errorf("pacchetti rimasti sulla VM: %+v", pl)
	}
	if pl, _ := s.ListPackages(ctx, newID); len(pl.Packages) != 1 {
		t.Errorf("pacchetti del nuovo asset: %+v", pl)
	}
	if vulnFinding(t, s, newID, "openssh") == nil {
		t.Error("finding non spostato con la separazione")
	}
	// Unione verso un asset che ha già un inventario: quello di src si scarta.
	ingest(t, s, "ssh", &collector.Result{Assets: []collector.FoundAsset{sshHost(t, "ssh:lab2/10.0.0.6", "other", "10.0.0.6", "bc:24:11:00:00:06",
		deb("bar", "2.0", "bar", "2.0"), deb("baz", "1", "baz", "1"))}})
	other := assetByName(t, s, "other")
	if err := s.MergeAssets(ctx, newID, other.ID, "guido"); err != nil {
		t.Fatal(err)
	}
	if pl, _ := s.ListPackages(ctx, other.ID); len(pl.Packages) != 2 || pl.Ref != "ssh:lab2/10.0.0.6" {
		t.Errorf("inventario di dst sostituito: %+v", pl)
	}
	if vulnFinding(t, s, newID, "openssh") != nil {
		t.Error("finding dell'asset scartato ancora aperto")
	}
	var n int
	s.DB.QueryRow(s.q(`SELECT COUNT(*) FROM package WHERE asset_id = ?`), newID).Scan(&n)
	if n != 0 {
		t.Errorf("%d pacchetti orfani", n)
	}
}

func TestVulnPolicy(t *testing.T) {
	if err := (VulnPolicy{MinSeverity: "negligible"}).Validate(); err == nil {
		t.Error("negligible accettato come soglia")
	}
	if err := (VulnPolicy{MinSeverity: "medium"}).Validate(); err != nil {
		t.Error(err)
	}
	p := VulnPolicy{}
	for _, c := range []struct {
		sev, fixed string
		want       bool
	}{{"critical", "1", true}, {"low", "1", true}, {"unknown", "1", true}, {"negligible", "1", false}, {"high", "", false}} {
		if p.Reportable(c.sev, c.fixed) != c.want {
			t.Errorf("%+v", c)
		}
	}
	p.MinSeverity = "medium"
	if p.Reportable("unknown", "1") || p.Reportable("low", "1") || !p.Reportable("medium", "1") {
		t.Error("soglia medium")
	}
}
