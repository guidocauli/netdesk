// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package vuln

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCVSS3(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1, // regreSSHion
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N": 0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N": 5.0,
	} {
		got, err := CVSS3Score(v)
		if err != nil || got != want {
			t.Errorf("%s = %v (%v), atteso %v", v, got, err, want)
		}
	}
	for _, bad := range []string{"", "AV:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N"} {
		if _, err := CVSS3Score(bad); err == nil {
			t.Errorf("%q accettato", bad)
		}
	}
}

func TestEcoFor(t *testing.T) {
	for _, c := range []struct{ id, ver, key, format string }{
		{"debian", "12", "Debian:12", FormatDeb},
		{"ubuntu", "24.04", "Ubuntu:24.04:LTS", FormatDeb},
		{"ubuntu", "24.10", "Ubuntu:24.10", FormatDeb},
		{"ubuntu", "23.04", "Ubuntu:23.04", FormatDeb},
		{"almalinux", "9.4", "AlmaLinux:9", FormatRPM},
		{"rocky", "8.10", "Rocky Linux:8", FormatRPM},
		{"rhel", "9.5", "Red Hat:enterprise_linux:9", FormatRPM},
	} {
		e, ok := EcoFor(c.id, c.ver)
		if !ok || e.Key != c.key || e.Format != c.format {
			t.Errorf("%s %s = %+v", c.id, c.ver, e)
		}
		if e2, ok := EcoByKey(e.Key); !ok || e2 != e {
			t.Errorf("EcoByKey(%s) = %+v", e.Key, e2)
		}
	}
	if _, ok := EcoFor("alpine", "3.20"); ok {
		t.Error("alpine non è supportata")
	}
	if _, ok := EcoFor("debian", ""); ok {
		t.Error("debian senza versione")
	}
}

func TestAffected(t *testing.T) {
	deb, _ := EcoFor("debian", "12")
	r := []Event{{Introduced: "0"}, {Fixed: "1:9.2p1-2+deb12u3"}}
	for v, want := range map[string]bool{"1:9.2p1-2+deb12u2": true, "1:9.2p1-2+deb12u3": false, "1:9.2p1-2+deb12u5": false, "1:9.2p1-2": true} {
		if got, fixed := affected(deb, r, v); got != want || (got && fixed != "1:9.2p1-2+deb12u3") {
			t.Errorf("%s: %v %q", v, got, fixed)
		}
	}
	// Due intervalli, uno introdotto più tardi e senza correzione.
	r = []Event{{Introduced: "1.0"}, {Fixed: "1.2"}, {Introduced: "2.0"}}
	for v, want := range map[string]bool{"0.9": false, "1.1": true, "1.5": false, "2.1": true} {
		if got, _ := affected(deb, r, v); got != want {
			t.Errorf("%s: %v", v, got)
		}
	}
	if _, fixed := affected(deb, r, "2.1"); fixed != "" {
		t.Errorf("correzione inesistente: %q", fixed)
	}
	r = []Event{{Introduced: "0"}, {LastAffected: "1.4"}}
	for v, want := range map[string]bool{"1.4": true, "1.4.1": false} {
		if got, _ := affected(deb, r, v); got != want {
			t.Errorf("last_affected %s: %v", v, got)
		}
	}
}

// writeZip crea un archivio OSV di prova.
func writeZip(t *testing.T, path string, files map[string]string) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for n, c := range files {
		w, _ := zw.Create(n)
		w.Write([]byte(c))
	}
	zw.Close()
	f.Close()
}

func TestUpdateFromMirror(t *testing.T) {
	mirror := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	writeZip(t, filepath.Join(mirror, "Debian", "all.zip"), map[string]string{
		"CVE-2024-6387.json": `{"id":"CVE-2024-6387","modified":"` + now + `","details":"race in sshd","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		  "affected":[{"package":{"name":"openssh","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.2p1-2+deb12u3"}]}],"ecosystem_specific":{"urgency":"high"}},
		             {"package":{"name":"openssh","ecosystem":"Debian:11"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
		"CVE-2023-0001.json": `{"id":"CVE-2023-0001","modified":"2024-01-01T00:00:00Z","details":"x","affected":[{"package":{"name":"foo","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"ecosystem_specific":{"urgency":"unimportant"}}]}`,
		"CVE-2023-0002.json": `{"id":"CVE-2023-0002","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"name":"foo","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
	})
	writeZip(t, filepath.Join(mirror, "Red Hat", "all.zip"), map[string]string{
		"RHSA-2024:4312.json": `{"id":"RHSA-2024:4312","modified":"2024-07-02T00:00:00Z","summary":"Red Hat Security Advisory: openssh security update","upstream":["CVE-2024-6387"],
		  "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		  "affected":[{"package":{"name":"openssh-server","ecosystem":"Red Hat:enterprise_linux:9::baseos"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:8.7p1-38.el9_4.1"}]}]},
		             {"package":{"name":"openssh-server","ecosystem":"Red Hat:enterprise_linux:9::appstream"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:8.7p1-38.el9_4.1"}]}]},
		             {"package":{"name":"openssh-server","ecosystem":"Red Hat:rhel_eus:9.2::baseos"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:8.7p1-30.el9_2.4"}]}]}]}`,
	})
	dir := t.TempDir()
	deb, _ := EcoFor("debian", "12")
	rh, _ := EcoFor("rhel", "9.4")
	idx, err := Update(context.Background(), dir, []Eco{deb, rh}, UpdateOptions{Mirror: mirror})
	if err != nil {
		t.Fatal(err)
	}
	if e := idx.Ecosystems["Debian:12"]; e == nil || e.Entries != 2 || len(e.Packages) != 2 || e.Stale() || e.Newest.Format(time.RFC3339) != now {
		t.Fatalf("Debian:12: %+v", e)
	}
	if e := idx.Ecosystems["Red Hat:enterprise_linux:9"]; e == nil || !e.Stale() {
		t.Errorf("archivio senza voci recenti non segnalato: %+v", e)
	}
	// Un ecosistema assente dall'archivio è un errore, non un database vuoto.
	if _, err := Update(context.Background(), t.TempDir(), []Eco{{Key: "Debian:99", Archive: "Debian", Format: FormatDeb}}, UpdateOptions{Mirror: mirror}); err == nil {
		t.Error("ecosistema senza voci accettato")
	}
	idx, err = Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := LoadMeta(dir); err != nil || m["Debian:12"].Entries != 2 || m["Debian:12"].Packages != 2 || m["Red Hat:enterprise_linux:9"].Source == "" {
		t.Fatalf("riassunto: %+v %v", m, err)
	}
	// Indice senza riassunto (versione precedente): letto per intero.
	os.Remove(filepath.Join(dir, metaFile))
	if m, err := LoadMeta(dir); err != nil || m["Debian:12"].Entries != 2 {
		t.Fatalf("riassunto ricostruito: %+v %v", m, err)
	}
	m := idx.Lookup(deb, "openssh", "1:9.2p1-2+deb12u2")
	if len(m) != 1 || m[0].Fixed != "1:9.2p1-2+deb12u3" || m[0].Severity != SevHigh || m[0].Score != 8.1 || m[0].CVEs[0] != "CVE-2024-6387" {
		t.Fatalf("openssh: %+v", m)
	}
	if m := idx.Lookup(deb, "openssh", "1:9.2p1-2+deb12u3"); len(m) != 0 {
		t.Errorf("versione corretta segnalata: %+v", m)
	}
	if m := idx.Lookup(deb, "foo", "1.0"); len(m) != 1 || m[0].Severity != SevNegligible || m[0].Fixed != "" {
		t.Errorf("foo: %+v", m)
	}
	m = idx.Lookup(rh, "openssh-server", "0:8.7p1-38.el9_4")
	if len(m) != 1 || m[0].Fixed != "0:8.7p1-38.el9_4.1" || len(m[0].Ranges) != 2 || m[0].Severity != SevHigh {
		t.Fatalf("rhel: %+v", m)
	}
	// Un aggiornamento parziale conserva gli altri ecosistemi.
	if _, err := Update(context.Background(), dir, []Eco{deb}, UpdateOptions{Mirror: mirror}); err != nil {
		t.Fatal(err)
	}
	if idx, _ = Load(dir); idx.Ecosystems["Red Hat:enterprise_linux:9"] == nil {
		t.Error("Red Hat perso nell'aggiornamento di Debian")
	}
	if _, err := Update(context.Background(), dir, []Eco{{Key: "AlmaLinux:9", Archive: "AlmaLinux"}}, UpdateOptions{Mirror: mirror}); err == nil {
		t.Error("archivio mancante non segnalato")
	}
}

func TestByModule(t *testing.T) {
	r := &SelfReport{Findings: []SelfFinding{
		{ID: "GO-3", Module: "stdlib", Version: "v1.26.0", Fixed: "v1.26.2", Level: "package"},
		{ID: "GO-1", Module: "stdlib", Version: "v1.26.0", Fixed: "v1.26.11", Level: "symbol"},
		{ID: "GO-2", Module: "stdlib", Version: "v1.26.0", Fixed: "v1.26.9", Level: "symbol"},
		{ID: "GO-4", Module: "golang.org/x/image", Version: "v0.24.0", Fixed: "v0.43.0", Level: "module"},
		{ID: "GO-5", Module: "golang.org/x/crypto", Version: "v0.58.0", Level: "module"},
	}}
	m := r.ByModule()
	if len(m) != 3 || m[0].Module != "stdlib" || !m[0].Used || m[0].Fixed != "v1.26.11" || len(m[0].IDs) != 3 || m[0].IDs[0] != "GO-1" {
		t.Fatalf("%+v", m)
	}
	if m[1].Module != "golang.org/x/crypto" || m[1].Used || m[1].Fixed != "" {
		t.Errorf("senza correzione: %+v", m[1])
	}
	if m[2].Fixed != "v0.43.0" {
		t.Errorf("%+v", m[2])
	}
}
