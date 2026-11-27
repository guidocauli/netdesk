package backend

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"netdesk/internal/api"
	"netdesk/internal/collector"
	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/store"
)

// operatorEnv prepara configurazione, database, lease DHCP e credenziali.
func operatorEnv(t *testing.T) (cfgPath string, key creds.Key) {
	t.Helper()
	dir := t.TempDir()
	leases := filepath.Join(dir, "dnsmasq.leases")
	os.WriteFile(leases, []byte("0 00:1b:21:00:00:22 10.10.60.22 nas *\n"), 0o600)
	db := filepath.Join(dir, "nd.db")
	st, err := store.Open("sqlite://" + db)
	if err != nil {
		t.Fatal(err)
	}
	st.Migrate()
	st.Close()
	cfgPath = filepath.Join(dir, "netdesk.yaml")
	os.WriteFile(cfgPath, []byte(fmt.Sprintf(`database:
  dsn: sqlite://%s
credentials:
  file: %s
vulns:
  dir: %s
networks:
  - cidr: 10.10.60.0/24
    name: lan
sources:
  - name: lease
    kind: dhcp
    target: %s
    options: {format: dnsmasq}
  - name: srv
    kind: ssh
    target: 127.0.0.1
    credential: ssh-x
    options: {port: "1", timeout_s: "2"}
`, db, filepath.Join(dir, "credentials.age"), filepath.Join(dir, "vulns"), leases)), 0o600)
	key = creds.Key{Passphrase: "codice"}
	v := &creds.Vault{Entries: map[string]creds.Entry{"ssh-x": {Kind: "ssh", Username: "u", Secret: "p"}}}
	if err := creds.Save(filepath.Join(dir, "credentials.age"), key, v); err != nil {
		t.Fatal(err)
	}
	return cfgPath, key
}

type lines struct {
	mu sync.Mutex
	l  []string
}

func (l *lines) log(f string, a ...any) {
	l.mu.Lock()
	l.l = append(l.l, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

func (l *lines) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.l, "\n")
}

func TestOperatorLocal(t *testing.T) {
	ctx := context.Background()
	cfgPath, key := operatorEnv(t)
	l, err := OpenLocal(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l.ConfigPath() != cfgPath {
		t.Error("ConfigPath")
	}
	si, err := l.Sources(ctx)
	if err != nil || len(si.Sources) != 2 {
		t.Fatal(si, err)
	}
	var lg lines
	if err := l.Run(ctx, Job{Op: "scan", Sources: []string{"lease"}}, lg.log); err != nil {
		t.Fatal(err, lg.text())
	}
	if !strings.Contains(lg.text(), "lease:") || !strings.Contains(lg.text(), "riconciliazione") {
		t.Errorf("avanzamento: %s", lg.text())
	}
	// Credenziale con la passphrase sbagliata: nessuna raccolta.
	n0, _ := l.ListScans(ctx, 100)
	if err := l.Run(ctx, Job{Op: "scan", Sources: []string{"srv"}, Key: creds.Key{Passphrase: "no"}}, lg.log); err == nil || !strings.Contains(err.Error(), "credenziali") {
		t.Errorf("passphrase sbagliata: %v", err)
	}
	if n1, _ := l.ListScans(ctx, 100); len(n1) != len(n0) {
		t.Error("raccolta registrata con le credenziali sbagliate")
	}
	// Passphrase giusta: la raccolta parte e fallisce (porta chiusa), registrata.
	if err := l.Run(ctx, Job{Op: "scan", Sources: []string{"srv"}, Key: key}, lg.log); err == nil || !strings.Contains(err.Error(), "srv") {
		t.Errorf("ssh porta chiusa: %v", err)
	}
	// Scansione puntuale: validata.
	if err := l.Run(ctx, Job{Op: "scan", Adhoc: &collector.Source{Name: "x", Kind: "nmap", Target: "-oX /tmp/x"}}, lg.log); err == nil {
		t.Error("destinazione con opzioni accettata")
	}
	if err := l.Run(ctx, Job{Op: "scan", Sources: []string{"nessuna"}}, lg.log); err == nil {
		t.Error("sorgente inesistente accettata")
	}
	// La configurazione si rilegge: una sorgente aggiunta dopo l'apertura c'è.
	leases := filepath.Join(filepath.Dir(cfgPath), "dnsmasq.leases")
	if err := config.SetSource(cfgPath, "", collector.Source{Name: "lease2", Kind: "dhcp", Target: leases, Options: map[string]string{"format": "dnsmasq"}}); err != nil {
		t.Fatal(err)
	}
	if err := l.Run(ctx, Job{Op: "scan", Sources: []string{"lease2"}}, lg.log); err != nil {
		t.Error(err)
	}
	if err := l.Run(ctx, Job{Op: "vulns-check"}, lg.log); err == nil || !strings.Contains(err.Error(), "vuoto") {
		t.Errorf("controllo senza database delle vulnerabilità: %v", err)
	}
	for _, op := range []string{"reconcile", "prune", "networks-sync"} {
		lg = lines{}
		if err := l.Run(ctx, Job{Op: op}, lg.log); err != nil || lg.text() == "" {
			t.Errorf("%s: %v %q", op, err, lg.text())
		}
	}
	if nets, _ := l.Networks(ctx); len(nets) == 0 {
		t.Error("reti non importate")
	}
	if err := l.Run(ctx, Job{Op: "boh"}, lg.log); err == nil {
		t.Error("operazione sconosciuta accettata")
	}
}

func TestOperatorRemote(t *testing.T) {
	ctx := context.Background()
	jobPoll = 20 * time.Millisecond
	cfgPath, key := operatorEnv(t)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	start := func(write bool, k *creds.Key) *Remote {
		srv := httptest.NewServer(api.NewWithOptions(st, api.Options{Token: "tok", Write: write, Config: cfg, CredKey: k}))
		t.Cleanup(srv.Close)
		r, err := NewRemote(RemoteOptions{URL: srv.URL, Token: "tok"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Health(ctx); err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := start(true, nil)
	if r.ConfigPath() != "" {
		t.Error("ConfigPath remoto")
	}
	si, err := r.Sources(ctx)
	if err != nil || len(si.Sources) != 2 || si.CredsAvailable {
		t.Fatal(si, err)
	}
	var lg lines
	if err := r.Run(ctx, Job{Op: "scan", Sources: []string{"all"}}, lg.log); err == nil || !strings.Contains(err.Error(), "key_file") {
		t.Errorf("credenziali assenti sul server: %v", err)
	}
	if err := r.Run(ctx, Job{Op: "scan", Sources: []string{"lease"}}, lg.log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lg.text(), "lease:") || !strings.Contains(lg.text(), "riconciliazione") {
		t.Errorf("avanzamento remoto: %s", lg.text())
	}
	if err := r.Run(ctx, Job{Op: "scan", Adhoc: &collector.Source{Name: "x", Kind: "dhcp", Target: "/x", Options: map[string]string{"format": "boh"}}}, lg.log); err == nil {
		t.Error("puntuale non valida accettata")
	}
	// Con la chiave del server la sorgente con credenziale parte (e fallisce sulla porta chiusa).
	r2 := start(true, &key)
	if si, _ := r2.Sources(ctx); !si.CredsAvailable {
		t.Error("credenziali del server non segnalate")
	}
	if err := r2.Run(ctx, Job{Op: "scan", Sources: []string{"srv"}}, lg.log); err == nil || !strings.Contains(err.Error(), "srv") {
		t.Errorf("srv remoto: %v", err)
	}
	// Interruzione: il server ferma l'operazione.
	cctx, cancel := context.WithCancel(ctx)
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()
	err = r2.Run(cctx, Job{Op: "scan", Adhoc: &collector.Source{Name: "lento", Kind: "ssh", Target: "10.255.255.1", Credential: "ssh-x",
		Options: map[string]string{"timeout_s": "20"}}}, lg.log)
	if !errors.Is(err, context.Canceled) && (err == nil || !strings.Contains(err.Error(), "lento")) {
		t.Errorf("interruzione: %v", err)
	}
	// Sola lettura.
	ro := start(false, nil)
	if err := ro.Run(ctx, Job{Op: "reconcile"}, lg.log); !errors.Is(err, ErrReadOnly) {
		t.Errorf("sola lettura: %v", err)
	}
	if acts, _ := st.ListActions(ctx, 50, ""); !strings.Contains(fmt.Sprint(acts), "job.scan") {
		t.Error("operazioni non registrate")
	}
}
