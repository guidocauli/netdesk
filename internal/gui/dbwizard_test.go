package gui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fyne.io/fyne/v2/test"

	"netdesk/internal/config"
	"netdesk/internal/dbsetup"
)

func TestDBWizardSQLite(t *testing.T) {
	a := newTestApp(t)
	dir := t.TempDir()
	w := a.dbWizard()
	if w.step != 0 || w.driver() != dbsetup.SQLite || !w.back.Hidden {
		t.Fatalf("partenza: passo %d %q", w.step, w.driver())
	}
	test.Tap(w.next)
	if w.step != 1 || w.serverBox.Visible() || !w.sqliteBox.Visible() {
		t.Fatalf("parametri SQLite: passo %d", w.step)
	}
	w.path.SetText("")
	test.Tap(w.next)
	if w.step != 1 || !strings.Contains(w.msg.Text, "percorso") {
		t.Fatalf("percorso vuoto accettato: %q", w.msg.Text)
	}
	dbPath := filepath.Join(dir, "dati", "netdesk.db")
	w.path.SetText(dbPath)
	test.Tap(w.next)
	cfgPath := filepath.Join(dir, "netdesk.yaml")
	w.cfgPath.SetText(cfgPath)
	if w.step != 2 || w.next.Text != "Crea" {
		t.Fatalf("configurazione: passo %d %q", w.step, w.next.Text)
	}
	test.Tap(w.next)
	if w.step != 3 || w.result == nil || w.doneB.Hidden || !strings.Contains(w.log.Text, "Database vuoto pronto") {
		t.Fatalf("creazione: %q %q", w.log.Text, w.msg.Text)
	}
	c, err := config.Load(cfgPath)
	if err != nil || c.Database.DSN != "sqlite://"+dbPath {
		t.Fatalf("configurazione: %+v %v", c.Database, err)
	}
	if st, _ := os.Stat(dbPath); st == nil || st.Mode().Perm() != 0o600 {
		t.Error("file del database mancante o con permessi aperti")
	}
	test.Tap(w.doneB)
	if a.be == nil || !strings.Contains(a.be.Describe(), "sqlite") {
		t.Fatalf("non connesso al nuovo database")
	}
	if a.FA.Preferences().String(prefConfig) != cfgPath {
		t.Error("configurazione non ricordata")
	}
}

func TestDBWizardServerFields(t *testing.T) {
	a := newTestApp(t)
	w := a.dbWizard()
	w.kind.SetSelected("PostgreSQL")
	test.Tap(w.next)
	if !w.serverBox.Visible() || w.userHostBox.Visible() || w.port.Text != "5432" || w.adminUser.Text != "postgres" || w.tls.Selected != "prefer" {
		t.Fatalf("PostgreSQL: porta %q amministratore %q tls %q", w.port.Text, w.adminUser.Text, w.tls.Selected)
	}
	w.kind.SetSelected("MySQL / MariaDB")
	if w.port.Text != "3306" || w.adminUser.Text != "root" || w.tls.Selected != "preferred" || !w.userHostBox.Visible() {
		t.Fatalf("MySQL: porta %q amministratore %q", w.port.Text, w.adminUser.Text)
	}
	// Password diverse, nome non valido: si resta al passo dei parametri.
	w.pass.SetText("a")
	w.pass2.SetText("b")
	test.Tap(w.next)
	if w.step != 1 || !strings.Contains(w.msg.Text, "coincidono") {
		t.Fatalf("password diverse: %q", w.msg.Text)
	}
	test.Tap(w.gen)
	if len(w.pass.Text) != 24 || w.pass.Text != w.pass2.Text || !w.generated {
		t.Fatal("password generata")
	}
	w.name.SetText("net-desk")
	test.Tap(w.next)
	if w.step != 1 || !strings.Contains(w.msg.Text, "nome del database") {
		t.Fatalf("nome non valido: %q", w.msg.Text)
	}
	w.name.SetText("netdesk")
	w.adminPass.SetText("x")
	test.Tap(w.next)
	if w.step != 2 || !strings.Contains(w.summary.Text, "mysql://netdesk:***@tcp(localhost:3306)/netdesk") ||
		!strings.Contains(w.summary.Text, "password generata") {
		t.Fatalf("riepilogo: %q %q", w.summary.Text, w.msg.Text)
	}
	test.Tap(w.back)
	w.create.SetChecked(false)
	if w.adminBox.Visible() {
		t.Error("credenziali dell'amministratore visibili senza creazione")
	}
}

// Con un PostgreSQL vero: NETDESK_TEST_ADMIN_PG=host:porta:utente:password.
func TestDBWizardPostgres(t *testing.T) {
	v := os.Getenv("NETDESK_TEST_ADMIN_PG")
	if v == "" {
		t.Skip("NETDESK_TEST_ADMIN_PG non impostato")
	}
	f := strings.SplitN(v, ":", 4)
	a := newTestApp(t)
	w := a.dbWizard()
	w.kind.SetSelected("PostgreSQL")
	test.Tap(w.next)
	w.host.SetText(f[0])
	w.port.SetText(f[1])
	w.name.SetText("nd_gui_wizard")
	w.user.SetText("nd_gui_user")
	test.Tap(w.gen)
	w.tls.SetSelected("disable")
	w.adminUser.SetText(f[2])
	w.adminPass.SetText(f[3])
	w.saveAdmin.SetChecked(true)
	if !w.vault.box.Visible() {
		t.Fatal("campi dell'archivio nascosti")
	}
	w.vault.pass.SetText("codice")
	w.vault.pass2.SetText("diverso")
	test.Tap(w.next)
	if w.step != 1 || !strings.Contains(w.msg.Text, "coincidono") {
		t.Fatalf("passphrase diverse accettate: %q", w.msg.Text)
	}
	w.vault.pass2.SetText("codice")
	test.Tap(w.next)
	cfgPath := filepath.Join(t.TempDir(), "netdesk.yaml")
	w.cfgPath.SetText(cfgPath)
	test.Tap(w.next)
	t.Cleanup(func() {
		p, _ := w.plan()
		dbsetup.DropForTests(p)
	})
	if w.result == nil {
		t.Fatalf("creazione: %q", w.log.Text)
	}
	if !strings.Contains(w.log.Text, "salvata cifrata") {
		t.Fatalf("amministratore non salvato: %q", w.log.Text)
	}
	test.Tap(w.doneB)
	if a.be == nil || !strings.Contains(a.be.Describe(), "postgres") {
		t.Fatal("non connesso")
	}

	// Cambio della password dell'utente di NetDesk con l'amministratore salvato.
	d := a.dbPasswordDialog()
	if d == nil || d.vault.repeatForm.Visible() || !d.vault.passForm.Visible() {
		t.Fatal("dialogo della password")
	}
	d.newPass.SetText("nuova'pw#1")
	d.newPass2.SetText("nuova'pw#1")
	d.vault.pass.SetText("sbagliata")
	test.Tap(d.run)
	if !strings.Contains(d.msg.Text, "archivio") {
		t.Fatalf("passphrase sbagliata: %q", d.msg.Text)
	}
	d.vault.pass.SetText("codice")
	test.Tap(d.run)
	if d.msg.Text != "" || !strings.Contains(d.log.Text, "cambiata") {
		t.Fatalf("cambio: %q %q", d.msg.Text, d.log.Text)
	}
	c, _ := config.Load(cfgPath)
	if np, _ := dbsetup.PlanFromDSN(c.Database.DSN); np.Password != "nuova'pw#1" {
		t.Fatalf("DSN non aggiornata: %s", c.Database.DSN)
	}
	if a.be == nil || !strings.Contains(a.be.Describe(), "postgres") {
		t.Fatal("non riconnesso")
	}
	// L'amministratore salvato senza passare dall'utente: serve un amministratore salvato o indicato.
	d.account.SetSelected(d.account.Options[1])
	if d.adminBox.Visible() {
		t.Error("campi dell'amministratore visibili cambiando l'amministratore salvato")
	}
}

func TestDBPasswordDialogSQLite(t *testing.T) {
	a := newTestApp(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "netdesk.yaml")
	config.SetDSN(cfgPath, "sqlite://"+filepath.Join(dir, "x.db"))
	a.conn = ConnectParams{Mode: ModeLocal, ConfigPath: cfgPath}
	if a.dbPasswordDialog() != nil {
		t.Error("dialogo aperto per SQLite")
	}
	a.conn = ConnectParams{Mode: ModeRemote, URL: "https://x"}
	if a.dbPasswordDialog() != nil {
		t.Error("dialogo aperto per il remoto")
	}
}
