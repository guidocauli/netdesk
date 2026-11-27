package gui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/store"
)

// opsEnv prepara configurazione, database SQLite, lease DHCP e credenziali.
func opsEnv(t *testing.T) (cfgPath, leases, credFile string) {
	t.Helper()
	dir := t.TempDir()
	leases = filepath.Join(dir, "dnsmasq.leases")
	os.WriteFile(leases, []byte("0 00:1b:21:00:00:22 10.10.60.22 nas *\n"), 0o600)
	db := filepath.Join(dir, "nd.db")
	st, err := store.Open("sqlite://" + db)
	if err != nil {
		t.Fatal(err)
	}
	st.Migrate()
	st.Close()
	credFile = filepath.Join(dir, "credentials.age")
	cfgPath = filepath.Join(dir, "netdesk.yaml")
	os.WriteFile(cfgPath, []byte(fmt.Sprintf(`# configurazione di prova
database:
  dsn: sqlite://%s
credentials:
  file: %s
vulns:
  dir: %s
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
`, db, credFile, filepath.Join(dir, "vulns"), leases)), 0o600)
	v := &creds.Vault{Entries: map[string]creds.Entry{"ssh-x": {Kind: "ssh", Username: "u", Secret: "p"}}}
	if err := creds.Save(credFile, creds.Key{Passphrase: "codice"}, v); err != nil {
		t.Fatal(err)
	}
	return
}

func connectLocal(t *testing.T, a *App, cfgPath string) {
	t.Helper()
	be, err := backend.OpenLocal(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	a.conn = ConnectParams{Mode: ModeLocal, ConfigPath: cfgPath}
	a.Connect(be)
	t.Cleanup(func() { be.Close() })
}

// find cerca nel contenuto i widget che soddisfano ok.
func find[T fyne.CanvasObject](root fyne.CanvasObject, ok func(T) bool) T {
	var zero T
	for _, o := range test.LaidOutObjects(root) {
		if x, is := o.(T); is && ok(x) {
			return x
		}
	}
	return zero
}

func button(root fyne.CanvasObject, text string) *widget.Button {
	return find(root, func(b *widget.Button) bool { return b.Text == text })
}

func lastModal(t *testing.T) *modal {
	t.Helper()
	if len(openModals) == 0 {
		t.Fatal("nessun dialogo aperto")
	}
	return openModals[len(openModals)-1]
}

func TestGUIMenuAndScans(t *testing.T) {
	cfgPath, leases, credFile := opsEnv(t)
	a := newTestApp(t)
	if !a.menu.items["Nuova scansione…"].Disabled || a.menu.items["Connessione…"].Disabled {
		t.Fatal("menu senza connessione")
	}
	connectLocal(t, a, cfgPath)
	for _, l := range []string{"Nuova scansione…", "Riconcilia", "Gestisci le credenziali…", "Gestisci sorgenti…", "Aggiorna il database delle vulnerabilità"} {
		if a.menu.items[l].Disabled {
			t.Errorf("voce %q spenta", l)
		}
	}
	if n := len(a.menu.sources.ChildMenu.Items); n != 2 {
		t.Fatalf("sottomenu delle sorgenti: %d voci", n)
	}

	// Sorgente senza credenziali dal menu.
	a.menu.sources.ChildMenu.Items[0].Action()
	if a.job == nil || a.job.err != nil || !strings.Contains(a.job.text(), "riconciliazione") {
		t.Fatalf("scansione lease: %v\n%s", a.job.err, a.job.text())
	}
	a.job.m.Hide()

	// Sorgente con credenziali: si chiede la passphrase, una volta sola.
	a.scanSources("srv")
	m := lastModal(t)
	if m.W.Title() != "Credenziali" {
		t.Fatalf("dialogo atteso: credenziali, aperto: %s", m.W.Title())
	}
	pass := find(m.W.Content(), func(e *widget.Entry) bool { return e.Password })
	pass.SetText("sbagliata")
	test.Tap(button(m.W.Content(), "Apri"))
	if m.closed || a.vaultKey != nil {
		t.Fatal("passphrase sbagliata accettata")
	}
	pass.SetText("codice")
	test.Tap(button(m.W.Content(), "Apri"))
	if !m.closed || a.vaultKey == nil || a.job.err == nil || !strings.Contains(a.job.err.Error(), "srv") {
		t.Fatalf("scansione srv: %v", a.job.err)
	}
	a.job.m.Hide()
	n := len(openModals)
	a.scanSources("srv")
	if a.job.m.closed || len(openModals) != n+1 {
		t.Error("passphrase richiesta di nuovo")
	}
	a.job.m.Hide()

	// Scansione puntuale: controlli, esecuzione, salvataggio come sorgente.
	a.scanDialog()
	sw := lastModal(t)
	if sw.W.Title() != "Nuova scansione" {
		t.Fatalf("dialogo: %s", sw.W.Title())
	}
	sw.Hide()
	si, _ := a.be.Sources(t.Context())
	v, _ := creds.Load(credFile, creds.Key{Passphrase: "codice"})
	w := a.showScanDialog(si, credKinds(v))
	w.tabs.SelectIndex(1)
	w.form.kind.SetSelected("Lease DHCP")
	w.form.target.SetText(leases)
	test.Tap(w.start)
	if !strings.Contains(w.msg.Text, "format") {
		t.Errorf("format mancante: %q", w.msg.Text)
	}
	w.form.kind.SetSelected("Switch e router (SNMP)")
	w.form.target.SetText("sw1.lan")
	w.form.cred.SetText("ssh-x")
	test.Tap(w.start)
	if !strings.Contains(w.msg.Text, "tipo ssh") {
		t.Errorf("credenziale del tipo sbagliato: %q", w.msg.Text)
	}
	w.form.kind.SetSelected("Rete (nmap)")
	if w.form.cred.Text != "" || !w.form.cred.Disabled() {
		t.Error("credenziale proposta per nmap")
	}
	w.form.kind.SetSelected("Lease DHCP")
	w.form.target.SetText(leases)
	w.form.options.SetText("format=dnsmasq")
	w.form.cred.SetText("")
	w.save.SetChecked(true)
	test.Tap(w.start)
	if !strings.Contains(w.msg.Text, "nome") {
		t.Errorf("salvataggio senza nome: %q", w.msg.Text)
	}
	w.form.name.SetText("lease-salvata")
	test.Tap(w.start)
	if w.msg.Text != "" || a.job.err != nil {
		t.Fatalf("puntuale salvata: %q %v", w.msg.Text, a.job.err)
	}
	a.job.m.Hide()
	c, _ := config.Load(cfgPath)
	if len(c.Sources) != 3 || c.Sources[2].Name != "lease-salvata" || c.Sources[2].Options["format"] != "dnsmasq" {
		t.Fatalf("sorgente salvata: %+v", c.Sources)
	}
	if len(a.menu.sources.ChildMenu.Items) != 3 {
		t.Error("menu non aggiornato")
	}
	// Puntuale nmap con opzioni nella destinazione: rifiutata.
	w = a.showScanDialog(si, nil)
	w.tabs.SelectIndex(1)
	w.form.kind.SetSelected("Rete (nmap)")
	w.form.target.SetText("10.0.0.0/24 -oX /tmp/x")
	test.Tap(w.start)
	if !strings.Contains(w.msg.Text, "opzioni") {
		t.Errorf("nmap con opzioni: %q", w.msg.Text)
	}
	w.m.Hide()

	// Altre operazioni dal menu.
	for _, l := range []string{"Riconcilia", "Applica la retention", "Importa le reti dalla configurazione"} {
		a.menu.items[l].Action()
		if a.job.err != nil || a.job.text() == "" {
			t.Errorf("%s: %v", l, a.job.err)
		}
		a.job.m.Hide()
	}
	a.menu.items["Stato del database…"].Action()
	if m := lastModal(t); !strings.Contains(find(m.W.Content(), func(l *widget.Label) bool { return strings.Contains(l.Text, "Schema") }).Text, "versione") {
		t.Error("stato del database")
	}
	// Nuova connessione: la passphrase si dimentica.
	connectLocal(t, a, cfgPath)
	if a.vaultKey != nil {
		t.Error("passphrase ricordata dopo la riconnessione")
	}
}

func TestGUISourcesManager(t *testing.T) {
	cfgPath, _, _ := opsEnv(t)
	a := newTestApp(t)
	connectLocal(t, a, cfgPath)
	w := a.sourcesDialog()
	if len(w.sources) != 2 {
		t.Fatal(w.sources)
	}
	root := w.m.W.Content()
	test.Tap(button(root, "Attiva/disattiva"))
	if m := lastModal(t); m.W.Title() != "Informazioni" && !strings.Contains(m.W.Title(), "Sorgenti") {
		t.Errorf("senza scelta: %s", m.W.Title())
	}
	lastModal(t).Hide()
	w.list.Select(0)
	test.Tap(button(root, "Attiva/disattiva"))
	c, _ := config.Load(cfgPath)
	if c.Sources[0].IsEnabled() {
		t.Fatal("sorgente non disattivata")
	}
	w.list.Select(0)
	test.Tap(button(root, "Attiva/disattiva"))
	if c, _ = config.Load(cfgPath); !c.Sources[0].IsEnabled() {
		t.Fatal("sorgente non riattivata")
	}
	// Nuova sorgente dal modulo.
	f := a.editSourceDialog(nil, nil)
	em := lastModal(t)
	f.kind.SetSelected("Rete (nmap)")
	f.name.SetText("lan")
	f.target.SetText("192.168.10.0/24")
	f.profile.SetSelected("quick")
	f.options.SetText("ports=22,80\nboh")
	test.Tap(button(em.W.Content(), "Salva"))
	if em.closed {
		t.Fatal("opzione senza = accettata")
	}
	f.options.SetText("ports=22,80")
	f.name.SetText("lease")
	test.Tap(button(em.W.Content(), "Salva"))
	if em.closed {
		t.Fatal("nome duplicato accettato")
	}
	f.name.SetText("lan")
	test.Tap(button(em.W.Content(), "Salva"))
	if !em.closed {
		t.Fatal("sorgente valida non salvata")
	}
	c, _ = config.Load(cfgPath)
	if len(c.Sources) != 3 || c.Sources[2].Profile != "quick" || c.Sources[2].Options["ports"] != "22,80" {
		t.Fatalf("%+v", c.Sources)
	}
	// Modifica con rinomina.
	f = a.editSourceDialog(&c.Sources[2], nil)
	em = lastModal(t)
	if f.target.Text != "192.168.10.0/24" || f.profile.Selected != "quick" {
		t.Fatal("modulo non riempito")
	}
	f.name.SetText("lan2")
	test.Tap(button(em.W.Content(), "Salva"))
	c, _ = config.Load(cfgPath)
	if c.Sources[2].Name != "lan2" || len(c.Sources) != 3 {
		t.Fatalf("rinomina: %+v", c.Sources)
	}
	// Eliminazione con conferma.
	w = a.sourcesDialog()
	w.list.Select(2)
	test.Tap(button(w.m.W.Content(), "Elimina"))
	cm := lastModal(t)
	test.Tap(button(cm.W.Content(), "Sì"))
	if c, _ = config.Load(cfgPath); len(c.Sources) != 2 {
		t.Fatal("sorgente non eliminata")
	}
	data, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(data), "# configurazione di prova") {
		t.Error("commenti persi")
	}
}

func TestGUICredentials(t *testing.T) {
	cfgPath, _, credFile := opsEnv(t)
	a := newTestApp(t)
	connectLocal(t, a, cfgPath)
	key := creds.Key{Passphrase: "codice"}
	v, _ := creds.Load(credFile, key)
	cw := a.showCreds(key, v)
	if len(cw.names) != 1 {
		t.Fatal(cw.names)
	}
	e := a.credEditDialog(cw, "", nil)
	e.name.SetText("ssh-x")
	e.secret.SetText("x")
	test.Tap(e.save)
	if !strings.Contains(e.msg.Text, "Esiste già") {
		t.Errorf("duplicato: %q", e.msg.Text)
	}
	e.name.SetText("snmp-ro")
	e.kind.SetSelected("snmp")
	e.user.SetText("monitor")
	e.secret.SetText("auth-pw")
	e.priv.SetText("priv-pw")
	e.extra.SetText("auth_proto=SHA256\npriv_secret=x")
	test.Tap(e.save)
	if !strings.Contains(e.msg.Text, "priv_secret") {
		t.Errorf("priv_secret negli extra: %q", e.msg.Text)
	}
	e.extra.SetText("auth_proto=SHA256")
	test.Tap(e.save)
	if !e.m.closed {
		t.Fatalf("non salvata: %q", e.msg.Text)
	}
	got, _ := creds.Load(credFile, key)
	s := got.Entries["snmp-ro"]
	if s.Secret != "auth-pw" || s.Extra["priv_secret"] != "priv-pw" || s.Extra["auth_proto"] != "SHA256" || s.Username != "monitor" {
		t.Fatalf("%+v", s)
	}
	// Modifica senza riscrivere i segreti: restano.
	e = a.credEditDialog(cw, "snmp-ro", nil)
	e.user.SetText("monitor2")
	test.Tap(e.save)
	got, _ = creds.Load(credFile, key)
	if s := got.Entries["snmp-ro"]; s.Username != "monitor2" || s.Secret != "auth-pw" || s.Extra["priv_secret"] != "priv-pw" {
		t.Fatalf("segreti persi: %+v", s)
	}
	// Eliminazione di una credenziale usata da una sorgente: avviso.
	cw.names = v.Names()
	cw.list.Refresh()
	for i, n := range cw.names {
		if n == "ssh-x" {
			cw.list.Select(i)
		}
	}
	test.Tap(button(cw.m.W.Content(), "Elimina"))
	cm := lastModal(t)
	if find(cm.W.Content(), func(l *widget.Label) bool { return strings.Contains(l.Text, "srv") }) == nil {
		t.Error("avviso sulle sorgenti che la usano assente")
	}
	test.Tap(button(cm.W.Content(), "Sì"))
	if got, _ = creds.Load(credFile, key); got.Entries["ssh-x"].Kind != "" {
		t.Error("non eliminata")
	}
	// Passaggio al file di chiave.
	keyPath := filepath.Join(filepath.Dir(cfgPath), "netdesk.key")
	if err := switchToKeyFile(cfgPath, credFile, got, keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := creds.Load(credFile, key); err == nil {
		t.Error("la passphrase apre ancora l'archivio")
	}
	byKey, err := creds.Load(credFile, creds.Key{KeyFile: keyPath})
	if err != nil || byKey.Entries["snmp-ro"].Secret != "auth-pw" {
		t.Fatal(err)
	}
	if _, kf, _ := config.CredentialsFor(cfgPath); kf != keyPath {
		t.Error("key_file non scritto nella configurazione")
	}
	// Con il file di chiave nessuna passphrase.
	opened := false
	a.unlockVault(false, func(creds.Key, *creds.Vault) { opened = true })
	if !opened {
		t.Error("archivio non aperto con il file di chiave")
	}
	// Un secondo passaggio: rifiutato, nulla cambia.
	if err := switchToKeyFile(cfgPath, credFile, got, keyPath); err == nil {
		t.Error("file di chiave sovrascritto")
	}
}

func TestGUIJobsReadOnly(t *testing.T) {
	a := newTestApp(t)
	if a.runJob(backend.Job{Op: "reconcile"}) != nil {
		t.Error("operazione senza connessione")
	}
}
