package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/config"
	"netdesk/internal/ipaddr"
	"netdesk/internal/store"
	"netdesk/internal/testseed"
	"netdesk/internal/vuln"
)

func vulnSetup(t *testing.T, write bool) (client, *store.Store, string) {
	st := testseed.Empty(t)
	ctx := context.Background()
	a, _, _ := ipaddr.Parse("10.0.0.5")
	sc, _ := st.StartScan(ctx, "ssh", "test", "")
	if _, err := st.Ingest(ctx, sc, &collector.Result{Assets: []collector.FoundAsset{{Ref: "ssh:lab/galaxy", Kind: "vm", Name: "galaxy",
		Interfaces:    []collector.FoundInterface{{Name: "ens18", MAC: "bc:24:11:00:00:05", IPs: []collector.FoundIP{{Addr: a, PrefixLen: 24}}}},
		PackagesKnown: true, Ecosystem: "Debian:12",
		Packages: []collector.FoundPackage{{Name: "openssh-server", Arch: "amd64", Version: "1:9.2p1-2", Source: "openssh", SourceVersion: "1:9.2p1-2"},
			{Name: "foo", Arch: "amd64", Version: "1", Source: "foo", SourceVersion: "1"}}}}}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Vulns.Dir = t.TempDir()
	srv := httptest.NewServer(NewWithOptions(st, Options{Token: "tok", Write: write, Config: cfg}))
	t.Cleanup(srv.Close)
	return client{t: t, url: srv.URL, tok: "tok"}, st, cfg.Vulns.Dir
}

func TestVulnsAPI(t *testing.T) {
	c, st, dir := vulnSetup(t, true)
	rows, _ := st.ListAssets(context.Background(), store.AssetFilter{})
	id := rows[0].ID

	// Database vuoto: il controllo lo dice (409), lo stato segnala la distribuzione mancante.
	if code, out := c.post("/api/v1/vulns/check", "{}"); code != 409 {
		t.Fatalf("controllo senza database: %d %v", code, out)
	}
	code, out := c.do("GET", "/api/v1/vulns/status", "", "")
	if code != 200 || len(out["missing"].([]any)) != 1 {
		t.Fatalf("stato: %d %v", code, out)
	}
	idx := &vuln.Index{Ecosystems: map[string]*vuln.EcoIndex{"Debian:12": {Updated: time.Now(), Newest: time.Now(), Entries: 2, Packages: map[string][]*vuln.Advisory{
		"openssh": {{ID: "CVE-2024-6387", CVEs: []string{"CVE-2024-6387"}, Severity: vuln.SevHigh, Score: 8.1,
			Ranges: [][]vuln.Event{{{Introduced: "0"}, {Fixed: "1:9.2p1-2+deb12u3"}}}}},
		"foo": {{ID: "CVE-2023-1", Severity: vuln.SevMedium, Ranges: [][]vuln.Event{{{Introduced: "0"}}}}},
	}}}}
	if err := idx.Save(dir); err != nil {
		t.Fatal(err)
	}
	code, out = c.post("/api/v1/vulns/check", "{}")
	if code != 200 || out["check"].(map[string]any)["matches"] != 2.0 {
		t.Fatalf("controllo: %d %v", code, out)
	}
	if la := lastActionFor(t, st); la.Action != store.ActVulnCheck || la.Actor == "" {
		t.Errorf("registro: %+v", la)
	}
	list := func(q string) []any {
		t.Helper()
		var v []any
		code := c.getJSON("/api/v1/vulns"+q, &v)
		if code != 200 {
			t.Fatalf("%s: %d", q, code)
		}
		return v
	}
	if v := list(""); len(v) != 1 {
		t.Errorf("solo quelle da segnalare: %v", v)
	}
	if v := list("?all=1"); len(v) != 2 {
		t.Errorf("tutte: %v", v)
	}
	if v := list("?all=1&asset=" + id + "&q=foo"); len(v) != 1 {
		t.Errorf("filtro: %v", v)
	}
	if code, _ := c.do("GET", "/api/v1/vulns?min=grave", "", ""); code != 400 {
		t.Errorf("gravità non valida: %d", code)
	}
	if code, _ := c.do("GET", "/api/v1/vulns?limit=0", "", ""); code != 400 {
		t.Errorf("limit: %d", code)
	}
	code, out = c.do("GET", "/api/v1/assets/"+id+"/packages", "", "")
	if code != 200 || len(out["packages"].([]any)) != 2 || out["ecosystem"] != "Debian:12" {
		t.Errorf("pacchetti: %d %v", code, out)
	}
	if code, _ := c.do("GET", "/api/v1/assets/nonesiste/packages", "", ""); code != 404 {
		t.Errorf("asset inesistente: %d", code)
	}
	code, out = c.do("GET", "/api/v1/assets/"+id, "", "")
	if code != 200 || out["vulns"] != 1.0 {
		t.Errorf("dettaglio: %v", out["vulns"])
	}
	// Il controllo richiede api.write.
	c2, _, _ := vulnSetup(t, false)
	if code, _ := c2.post("/api/v1/vulns/check", "{}"); code != 403 {
		t.Errorf("controllo senza api.write: %d", code)
	}
}

func lastActionFor(t *testing.T, st *store.Store) store.ActionRow {
	t.Helper()
	l, err := st.ListActions(context.Background(), 1, "vulns")
	if err != nil || len(l) == 0 {
		t.Fatalf("registro: %v", err)
	}
	return l[0]
}

func (c client) getJSON(path string, v any) int {
	c.t.Helper()
	req, _ := http.NewRequest("GET", c.url+path, nil)
	req.Header.Set("Authorization", "Bearer "+c.tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(v)
	return resp.StatusCode
}
