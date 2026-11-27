package backend

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"netdesk/internal/api"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
	"netdesk/internal/store"
	"netdesk/internal/testseed"
)

func remoteFor(t *testing.T, st *store.Store, token string) *Remote {
	return remoteWith(t, st, token, false)
}

func remoteWith(t *testing.T, st *store.Store, token string, write bool) *Remote {
	t.Helper()
	srv := httptest.NewServer(api.NewWithOptions(st, api.Options{Token: token, Web: false, Write: write}))
	t.Cleanup(srv.Close)
	r, err := NewRemote(RemoteOptions{URL: srv.URL, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// sameJSON confronta due risultati attraverso la loro forma JSON, che è ciò
// che la GUI vede in entrambe le modalità.
func sameJSON(t *testing.T, what string, a, b any) {
	t.Helper()
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	var va, vb any
	json.Unmarshal(ja, &va)
	json.Unmarshal(jb, &vb)
	// Una lista vuota è null in locale e [] dall'API: per la GUI è uguale.
	for _, v := range []*any{&va, &vb} {
		if l, ok := (*v).([]any); ok && len(l) == 0 {
			*v = nil
		}
	}
	if !reflect.DeepEqual(va, vb) {
		t.Errorf("%s: locale e remoto differiscono\nlocale: %s\nremoto: %s", what, ja, jb)
	}
}

func TestLocalRemoteEquivalent(t *testing.T) {
	st := testseed.Seed(t)
	loc := NewLocal(st, "test")
	rem := remoteFor(t, st, "s3cret")
	ctx := context.Background()

	type call struct {
		name string
		f    func(Backend) (any, error)
	}
	assets, err := loc.ListAssets(ctx, store.AssetFilter{})
	if err != nil || len(assets) < 5 {
		t.Fatalf("asset: %v %d", err, len(assets))
	}
	var galaxy string
	for _, a := range assets {
		if a.Name == "galaxy" {
			galaxy = a.ID
		}
	}
	calls := []call{
		{"summary", func(b Backend) (any, error) { return b.Summary(ctx) }},
		{"scans", func(b Backend) (any, error) { return b.ListScans(ctx, 10) }},
		{"assets", func(b Backend) (any, error) { return b.ListAssets(ctx, store.AssetFilter{}) }},
		{"assets vm", func(b Backend) (any, error) { return b.ListAssets(ctx, store.AssetFilter{Kind: "vm"}) }},
		{"assets q", func(b Backend) (any, error) { return b.ListAssets(ctx, store.AssetFilter{Query: "<b>"}) }},
		{"assets provisional", func(b Backend) (any, error) {
			return b.ListAssets(ctx, store.AssetFilter{Status: "provisional", Limit: 5})
		}},
		{"asset", func(b Backend) (any, error) { return b.GetAsset(ctx, galaxy) }},
		{"map", func(b Backend) (any, error) { return b.Map(ctx, 0, true) }},
		{"map novm", func(b Backend) (any, error) { return b.Map(ctx, 0, false) }},
		{"map vlan", func(b Backend) (any, error) { return b.Map(ctx, 10, true) }},
		{"ips", func(b Backend) (any, error) { return b.ListIPs(ctx, model.IPFilter{}) }},
		{"ips v6", func(b Backend) (any, error) { return b.ListIPs(ctx, model.IPFilter{Family: ipaddr.V6}) }},
		{"ips net", func(b Backend) (any, error) {
			return b.ListIPs(ctx, model.IPFilter{Network: "10.10.1.0/24", Family: ipaddr.V4, AssetKind: "vm", Limit: 2})
		}},
		{"ips vlan", func(b Backend) (any, error) { return b.ListIPs(ctx, model.IPFilter{VLAN: 10, IncludeLinkLocal: true}) }},
		{"vlans", func(b Backend) (any, error) { return b.ListVLANs(ctx, 0) }},
		{"vlan 10", func(b Backend) (any, error) { return b.ListVLANs(ctx, 10) }},
		{"vxlan", func(b Backend) (any, error) { return b.ListVNIs(ctx) }},
		{"findings", func(b Backend) (any, error) { return b.ListFindings(ctx, store.FindingFilter{}) }},
		{"findings all", func(b Backend) (any, error) {
			return b.ListFindings(ctx, store.FindingFilter{State: store.FindingsAll, Rule: "dns_orphan"})
		}},
		{"links", func(b Backend) (any, error) { return b.ListLinks(ctx, "") }},
		{"links lldp", func(b Backend) (any, error) { return b.ListLinks(ctx, "lldp") }},
	}
	for _, c := range calls {
		a, err1 := c.f(loc)
		b, err2 := c.f(rem)
		if err1 != nil || err2 != nil {
			t.Errorf("%s: locale %v, remoto %v", c.name, err1, err2)
			continue
		}
		sameJSON(t, c.name, a, b)
	}
	// Controlli di contenuto, perché due risultati vuoti sarebbero "uguali".
	sum, _ := rem.Summary(ctx)
	if sum.AssetsByKind["vm"] != 2 || sum.FindingsByRule["provisional_asset"] != 1 || sum.FindingsByRule["dns_orphan"] != 1 {
		t.Errorf("riepilogo remoto inatteso: %+v", sum)
	}
	d, _ := rem.GetAsset(ctx, galaxy)
	if d == nil || len(d.Interfaces) != 1 || len(d.Interfaces[0].IPs) != 2 {
		t.Errorf("scheda galaxy: %+v", d)
	}
	v6, _ := rem.ListIPs(ctx, model.IPFilter{Family: ipaddr.V6})
	if len(v6) != 1 || v6[0].Address != "2001:db8::5" {
		t.Errorf("IPv6: %+v", v6)
	}
	g, _ := rem.Map(ctx, 0, true)
	if g == nil || len(g.Edges) == 0 {
		t.Errorf("mappa senza archi: %+v", g)
	}
}

func TestRemoteErrors(t *testing.T) {
	st := testseed.Seed(t)
	ctx := context.Background()
	rem := remoteFor(t, st, "s3cret")

	for _, id := range []string{"00000000-0000-0000-0000-000000000000", "non-uuid", "../summary", "a/b", ""} {
		if _, err := rem.GetAsset(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetAsset(%q): atteso ErrNotFound, ottenuto %v", id, err)
		}
	}
	bad, _ := NewRemote(RemoteOptions{URL: rem.base.String(), Token: "sbagliato"})
	if _, err := bad.Summary(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("token errato: %v", err)
	}
	none, _ := NewRemote(RemoteOptions{URL: rem.base.String()})
	if _, err := none.Summary(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("senza token: %v", err)
	}
	if _, err := rem.ListLinks(ctx, "xyz"); err == nil || !strings.Contains(err.Error(), "method") {
		t.Errorf("errore del server non riportato: %v", err)
	}
	h, err := rem.Health(ctx)
	if err != nil || h["database"] != "sqlite" {
		t.Errorf("health: %v %v", h, err)
	}
}

func TestNewRemoteValidation(t *testing.T) {
	cases := map[string]string{
		"":                                  "vuoto",
		"ftp://host":                        "schema",
		"https://":                          "host",
		"https://u:p@host":                  "credenziali",
		"https://host/api/v1":               "percorso",
		"https://host?x=1":                  "parametri",
		"http://netdesk.elixirservices.lan": "chiaro",
		"http://10.0.0.5:8470":              "chiaro",
	}
	for u, want := range cases {
		_, err := NewRemote(RemoteOptions{URL: u, Token: "t"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: atteso errore con %q, ottenuto %v", u, want, err)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8470", "http://localhost:8470/", "http://[::1]:8470", "https://netdesk.lan:8470", "netdesk.lan:8470"} {
		r, err := NewRemote(RemoteOptions{URL: u, Token: "t"})
		if err != nil {
			t.Errorf("%q: %v", u, err)
			continue
		}
		if strings.Contains(r.Describe(), "t@") {
			t.Errorf("descrizione con segreti: %s", r.Describe())
		}
	}
	// Senza token l'http in chiaro verso un server remoto è ammesso.
	if _, err := NewRemote(RemoteOptions{URL: "http://10.0.0.5:8470"}); err != nil {
		t.Errorf("http senza token: %v", err)
	}
	if r, _ := NewRemote(RemoteOptions{URL: "netdesk.lan"}); r.base.Scheme != "https" {
		t.Errorf("senza schema deve usare https: %s", r.base)
	}
	if _, err := NewRemote(RemoteOptions{URL: "https://h", CAFile: "/nonesiste.pem"}); err == nil {
		t.Error("CA inesistente accettata")
	}
	junk := filepath.Join(t.TempDir(), "junk.pem")
	os.WriteFile(junk, []byte("niente"), 0o600)
	if _, err := NewRemote(RemoteOptions{URL: "https://h", CAFile: junk}); err == nil {
		t.Error("CA non PEM accettata")
	}
}

// Un server ostile o sbagliato non deve far leggere alla GUI dati arbitrari.
func TestRemoteHostileServer(t *testing.T) {
	var gotAuth []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/summary", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>login</html>"))
	})
	mux.HandleFunc("/api/v1/scans", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://altrove.example/rubo", http.StatusFound)
	})
	mux.HandleFunc("/api/v1/assets", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("["))
		chunk := []byte(strings.Repeat(" ", 1<<20))
		for i := 0; i < MaxResponse>>20+2; i++ {
			w.Write(chunk)
		}
	})
	mux.HandleFunc("/api/v1/vxlan", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"non":"una lista"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r, err := NewRemote(RemoteOptions{URL: srv.URL, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := r.Summary(ctx); err == nil || !strings.Contains(err.Error(), "non JSON") {
		t.Errorf("HTML accettato: %v", err)
	}
	if _, err := r.ListScans(ctx, 5); err == nil || !strings.Contains(err.Error(), "reindirizzamento") {
		t.Errorf("redirect seguito: %v", err)
	}
	if _, err := r.ListAssets(ctx, store.AssetFilter{}); err == nil || !strings.Contains(err.Error(), "oltre") {
		t.Errorf("risposta enorme accettata: %v", err)
	}
	if _, err := r.ListVNIs(ctx); err == nil {
		t.Error("JSON di forma errata accettato")
	}
	if len(gotAuth) != 1 || gotAuth[0] != "Bearer tok" {
		t.Errorf("intestazione Authorization: %v", gotAuth)
	}
}

func TestOpenLocal(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "netdesk.yaml")
	db := filepath.Join(dir, "sub", "x.db")
	os.WriteFile(cfg, []byte("database:\n  dsn: sqlite://"+db+"\n"), 0o600)
	if _, err := OpenLocal(cfg); err == nil || !strings.Contains(err.Error(), "inesistente") {
		t.Errorf("database inesistente: %v", err)
	}
	if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
		t.Error("OpenLocal ha creato un database vuoto")
	}
	os.MkdirAll(filepath.Dir(db), 0o700)
	st, _ := store.Open("sqlite://" + db)
	st.Migrate()
	st.Close()
	os.Chmod(db, 0o644)
	l, err := OpenLocal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, _ := os.Stat(db); fi.Mode().Perm() != 0o600 {
		t.Errorf("permessi del database: %v", fi.Mode().Perm())
	}
	if !strings.Contains(l.Describe(), "x.db") {
		t.Errorf("descrizione: %s", l.Describe())
	}
	if _, err := l.Summary(context.Background()); err != nil {
		t.Error(err)
	}
	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("retention:\n  observation_days: 0\n"), 0o600)
	if _, err := OpenLocal(bad); err == nil {
		t.Error("configurazione non valida accettata")
	}
}

func TestDescribeDSN(t *testing.T) {
	for dsn, want := range map[string]string{
		"postgres://nd:segreto@db.lan:5432/netdesk?sslmode=require": "db.lan:5432/netdesk",
		"mysql://nd:segreto@tcp(db.lan:3306)/netdesk":               "db.lan:3306/netdesk",
		"sqlite:///home/g/.config/netdesk/netdesk.db?_pragma=x":     "netdesk.db",
	} {
		got := describeDSN(dsn)
		if got != want || strings.Contains(got, "segreto") {
			t.Errorf("%s: %q, atteso %q", dsn, got, want)
		}
	}
}

// La gestione funziona uguale in locale e in remoto: stessa sequenza di
// operazioni, stessi effetti sul database.
func TestManageLocalRemote(t *testing.T) {
	ctx := context.Background()
	run := func(t *testing.T, b Backend, st *store.Store) {
		t.Helper()
		if !b.CanWrite() {
			t.Fatal("CanWrite falso")
		}
		id := func(name string) string {
			rows, _ := st.ListAssets(ctx, store.AssetFilter{})
			for _, r := range rows {
				if r.Name == name {
					return r.ID
				}
			}
			t.Fatalf("asset %s assente", name)
			return ""
		}
		galaxy, web, prov := id("galaxy"), id("web <b>01</b>"), id("10.10.1.99")
		owner := "bioinfo"
		if err := b.EditAsset(ctx, galaxy, store.AssetPatch{Owner: &owner}); err != nil {
			t.Fatal(err)
		}
		if err := b.ConfirmAsset(ctx, prov, "physical", "stampante"); err != nil {
			t.Fatal(err)
		}
		if err := b.ConfirmAsset(ctx, prov, "", ""); !store.IsInvalid(err) || !strings.Contains(err.Error(), "provvisorio") {
			t.Errorf("seconda conferma: %v", err)
		}
		if err := b.Retire(ctx, "00000000-0000-0000-0000-000000000000"); !errors.Is(err, ErrNotFound) {
			t.Errorf("asset inesistente: %v", err)
		}
		if err := b.Retire(ctx, "../x"); !errors.Is(err, ErrNotFound) {
			t.Errorf("id con barra: %v", err)
		}
		if err := b.Merge(ctx, web, galaxy); err != nil {
			t.Fatal(err)
		}
		nid, err := b.Split(ctx, galaxy, "proxmox:pve/qemu/101")
		if err != nil || nid == "" {
			t.Fatalf("separazione: %q %v", nid, err)
		}
		if err := b.Distinct(ctx, galaxy, nid); err != nil {
			t.Fatal(err)
		}
		fs, _ := b.ListFindings(ctx, store.FindingFilter{Rule: "dns_orphan"})
		if len(fs) != 1 {
			t.Fatalf("dns_orphan: %d", len(fs))
		}
		until := time.Now().Add(48 * time.Hour)
		if err := b.Accept(ctx, fs[0].ID, "failover", &until); err != nil {
			t.Fatal(err)
		}
		if acc, _ := b.ListFindings(ctx, store.FindingFilter{State: store.FindingsAccepted}); len(acc) != 1 || acc[0].AckUntil == nil {
			t.Errorf("accettate: %+v", acc)
		}
		if err := b.Unaccept(ctx, fs[0].ID); err != nil {
			t.Fatal(err)
		}
		netID, err := b.CreateNetwork(ctx, store.NetworkInput{CIDR: "10.10.1.0/24", VLANID: 10})
		if err != nil {
			t.Fatal(err)
		}
		if err := b.EditNetwork(ctx, netID, store.NetworkInput{Name: "servizi", VLANID: 10}); err != nil {
			t.Fatal(err)
		}
		nets, _ := b.Networks(ctx)
		if len(nets) != 1 || nets[0].Name != "servizi" || nets[0].IPs != 3 {
			t.Errorf("reti: %+v", nets)
		}
		if _, err := b.CreateNetwork(ctx, store.NetworkInput{CIDR: "10.10.1.0/24"}); !store.IsInvalid(err) {
			t.Errorf("rete doppia: %v", err)
		}
		if err := b.RemoveNetwork(ctx, netID); err != nil {
			t.Fatal(err)
		}
		if err := b.Reactivate(ctx, galaxy); !store.IsInvalid(err) {
			t.Errorf("riattivazione di un attivo: %v", err)
		}
		acts, err := b.Actions(ctx, 100, "")
		if err != nil || len(acts) < 12 {
			t.Errorf("registro: %d %v", len(acts), err)
		}
		if only, _ := b.Actions(ctx, 100, "asset:"+galaxy); len(only) == 0 {
			t.Error("registro filtrato vuoto")
		}
	}
	t.Run("locale", func(t *testing.T) {
		st := testseed.Seed(t)
		run(t, NewLocal(st, "prova"), st)
		acts, _ := st.ListActions(ctx, 1, "")
		if !strings.HasPrefix(acts[0].Actor, "gui:") {
			t.Errorf("attore locale: %q", acts[0].Actor)
		}
	})
	t.Run("remoto", func(t *testing.T) {
		st := testseed.Seed(t)
		r := remoteWith(t, st, "tok", true)
		if _, err := r.Health(ctx); err != nil {
			t.Fatal(err)
		}
		run(t, r, st)
		acts, _ := st.ListActions(ctx, 1, "")
		if !strings.HasPrefix(acts[0].Actor, "api:"+User()+"@") {
			t.Errorf("attore remoto: %q", acts[0].Actor)
		}
	})
	t.Run("sola lettura", func(t *testing.T) {
		st := testseed.Seed(t)
		r := remoteWith(t, st, "tok", false)
		if _, err := r.Health(ctx); err != nil {
			t.Fatal(err)
		}
		if r.CanWrite() {
			t.Error("CanWrite vero con api.write spento")
		}
		rows, _ := st.ListAssets(ctx, store.AssetFilter{})
		if err := r.Retire(ctx, rows[0].ID); !errors.Is(err, ErrReadOnly) {
			t.Errorf("scrittura su server in sola lettura: %v", err)
		}
		if _, err := r.Networks(ctx); err != nil {
			t.Errorf("lettura delle reti: %v", err)
		}
	})
}
