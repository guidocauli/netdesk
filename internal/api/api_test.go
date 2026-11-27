package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"netdesk/internal/store"
)

func TestAPI(t *testing.T) {
	st, err := store.Open("sqlite://" + filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, "tok"))
	defer srv.Close()

	get := func(path, token string) *http.Response {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if r := get("/api/v1/health", ""); r.StatusCode != 401 {
		t.Errorf("senza token: atteso 401, ottenuto %d", r.StatusCode)
	}
	r := get("/api/v1/health", "tok")
	var h map[string]any
	json.NewDecoder(r.Body).Decode(&h)
	if r.StatusCode != 200 || h["database"] != "sqlite" {
		t.Errorf("health: %d %v", r.StatusCode, h)
	}
	if r := get("/api/v1/ips?family=6&network=2001:db8::/32", "tok"); r.StatusCode != 200 {
		t.Errorf("ips: %d", r.StatusCode)
	}
	if r := get("/api/v1/ips?family=5", "tok"); r.StatusCode != 400 {
		t.Errorf("family errata: atteso 400, ottenuto %d", r.StatusCode)
	}
	if r := get("/api/v1/links?method=lldp", "tok"); r.StatusCode != 200 {
		t.Errorf("links: %d", r.StatusCode)
	}
	if r := get("/api/v1/links?method=x", "tok"); r.StatusCode != 400 {
		t.Errorf("links con metodo errato: %d", r.StatusCode)
	}
	for path, code := range map[string]int{"/api/v1/vlans": 200, "/api/v1/vlans?vlan=10": 200, "/api/v1/vlans?vlan=0": 400,
		"/api/v1/vxlan": 200, "/api/v1/ips?vlan=10": 200, "/api/v1/ips?vlan=x": 400} {
		if r := get(path, "tok"); r.StatusCode != code {
			t.Errorf("%s: atteso %d, ottenuto %d", path, code, r.StatusCode)
		}
	}
	for path, code := range map[string]int{
		"/api/v1/summary": 200, "/api/v1/scans": 200, "/api/v1/scans?limit=0": 400, "/api/v1/assets": 200,
		"/api/v1/assets?q=x&kind=vm": 200, "/api/v1/assets/nonesiste": 404,
		"/api/v1/assets/00000000-0000-0000-0000-000000000000": 404, "/api/v1/map": 200, "/api/v1/map?vlan=10&vms=0": 200,
		"/api/v1/map?vlan=9999": 400, "/api/v1/boh": 404,
	} {
		if r := get(path, "tok"); r.StatusCode != code {
			t.Errorf("%s: atteso %d, ottenuto %d", path, code, r.StatusCode)
		}
	}
	// L'interfaccia si carica senza token (non contiene dati), con CSP e header di sicurezza.
	for _, path := range []string{"/", "/app.js", "/style.css", "/cytoscape.min.js", "/favicon.png"} {
		r := get(path, "")
		if r.StatusCode != 200 || r.Header.Get("Content-Security-Policy") == "" || r.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d CSP=%q", path, r.StatusCode, r.Header.Get("Content-Security-Policy"))
		}
	}
	if resp, err := http.Post(srv.URL+"/", "text/plain", nil); err != nil || resp.StatusCode != 405 {
		t.Errorf("POST sull'interfaccia: %v %v", resp, err)
	}
	if r := get("/api/v1/summary", ""); r.StatusCode != 401 {
		t.Errorf("i dati senza token: %d", r.StatusCode)
	}
	if r := get("/api/v1/findings", "tok"); r.StatusCode != 200 {
		t.Errorf("findings: %d", r.StatusCode)
	}
	if r := get("/api/v1/ips?network=boh", "tok"); r.StatusCode != 400 {
		t.Errorf("rete errata: atteso 400, ottenuto %d", r.StatusCode)
	}
}

func TestCheckListen(t *testing.T) {
	if CheckListen("127.0.0.1:8470", "") != nil {
		t.Error("localhost senza token deve essere ammesso")
	}
	if CheckListen("0.0.0.0:8470", "") == nil {
		t.Error("0.0.0.0 senza token deve essere rifiutato")
	}
	if CheckListen("0.0.0.0:8470", "x") != nil {
		t.Error("0.0.0.0 con token deve essere ammesso")
	}
}

func TestNoWeb(t *testing.T) {
	st, err := store.Open("sqlite://" + filepath.Join(t.TempDir(), "noweb.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewWithOptions(st, Options{Token: "tok", Web: false}))
	defer srv.Close()
	for _, p := range []string{"/", "/index.html", "/app.js", "/cytoscape.min.js"} {
		r, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 404 {
			t.Errorf("%s con web disattivato: atteso 404, ottenuto %d", p, r.StatusCode)
		}
	}
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/summary", nil)
	req.Header.Set("Authorization", "Bearer tok")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Errorf("API con web disattivato: %d", r.StatusCode)
	}
	// Il token resta obbligatorio anche senza interfaccia.
	r, _ = http.Get(srv.URL + "/api/v1/summary")
	r.Body.Close()
	if r.StatusCode != 401 {
		t.Errorf("senza token: %d", r.StatusCode)
	}
}

func TestHelpPages(t *testing.T) {
	st, err := store.Open("sqlite://" + filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.Migrate()
	srv := httptest.NewServer(New(st, "tok"))
	defer srv.Close()
	get := func(p string) (int, string, http.Header) {
		r, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b), r.Header
	}
	code, body, h := get("/help/")
	if code != 200 || !strings.Contains(body, "Introduzione") || h.Get("Content-Security-Policy") == "" {
		t.Errorf("indice: %d csp=%q", code, h.Get("Content-Security-Policy"))
	}
	if strings.Contains(body, "<script") {
		t.Error("script nella guida")
	}
	if code, body, _ := get("/help/gestione"); code != 200 || !strings.Contains(body, `class="active">Gestione`) || !strings.Contains(body, `href="/help/correlazione"`) {
		t.Errorf("argomento: %d", code)
	}
	if code, body, _ := get("/help/tutto"); code != 200 || strings.Count(body, "<section") < 15 {
		t.Errorf("guida completa: %d %d sezioni", code, strings.Count(body, "<section"))
	}
	for _, p := range []string{"/help/nonesiste", "/help/../api/v1/summary", "/help/%3Cscript%3E"} {
		if code, body, _ := get(p); code == 200 && !strings.Contains(body, "Introduzione") || strings.Contains(body, "<script>") {
			t.Errorf("%s: %d", p, code)
		}
	}
	r, _ := http.Post(srv.URL+"/help/", "text/plain", nil)
	r.Body.Close()
	if r.StatusCode != 405 {
		t.Errorf("POST sulla guida: %d", r.StatusCode)
	}
	// Senza interfaccia web la guida non c'è.
	srv2 := httptest.NewServer(NewWithOptions(st, Options{Web: false}))
	defer srv2.Close()
	r, _ = http.Get(srv2.URL + "/help/")
	r.Body.Close()
	if r.StatusCode != 404 {
		t.Errorf("guida con --no-web: %d", r.StatusCode)
	}
}
