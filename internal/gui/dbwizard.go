package gui

// Procedura guidata per creare un database vuoto: tipo, parametri,
// configurazione, creazione. Usa internal/dbsetup come "netdesk db create".
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/dbsetup"
	"netdesk/internal/store"
)

var dbKinds = []struct{ driver, label, help string }{
	{dbsetup.SQLite, "SQLite", "Un file sul computer: per uso personale o per un solo server. Nessun server da installare."},
	{dbsetup.MySQL, "MySQL / MariaDB", "Un server condiviso: più persone o un server NetDesk sempre attivo."},
	{dbsetup.Postgres, "PostgreSQL", "Un server condiviso, con i tipi nativi per indirizzi e reti."},
}

// dbWizard tiene lo stato della procedura.
type dbWizard struct {
	a    *App
	d    *modal
	step int

	kind                       *widget.RadioGroup
	kindHelp                   *widget.Label
	path                       *widget.Entry
	host, port, name, user     *widget.Entry
	pass, pass2                *widget.Entry
	tls                        *widget.Select
	userHost                   *widget.Entry
	create                     *widget.Check
	adminUser, adminPass       *widget.Entry
	saveAdmin                  *widget.Check
	vault                      *vaultBox
	cfgPath                    *widget.Entry
	writeCfg                   *widget.Check
	summary, msg, log          *widget.Label
	back, next, doneB, cancelB *widget.Button
	gen, existing              *widget.Button
	stepLabel                  *widget.Label
	body                       *fyne.Container
	pages                      []fyne.CanvasObject
	serverBox, adminBox        *fyne.Container
	userHostBox                *fyne.Container
	sqliteBox                  *fyne.Container
	result                     *dbsetup.Result
	generated                  bool
	created                    string // configurazione scritta
}

// NewDatabaseWizard apre la procedura guidata per creare un database.
func (a *App) NewDatabaseWizard() { a.dbWizard() }

func (a *App) dbWizard() *dbWizard {
	w := &dbWizard{a: a}
	cfgDefault := a.FA.Preferences().StringWithFallback(prefConfig, config.Path())

	// 1. Tipo.
	labels := make([]string, len(dbKinds))
	for i, k := range dbKinds {
		labels[i] = k.label
	}
	w.kindHelp = widget.NewLabel("")
	w.kindHelp.Wrapping = fyne.TextWrapWord
	w.kind = widget.NewRadioGroup(labels, func(s string) {
		for _, k := range dbKinds {
			if k.label == s {
				w.kindHelp.SetText(k.help)
			}
		}
		w.kindChanged()
	})
	w.kind.Required = true

	// 2. Parametri.
	w.path = widget.NewEntry()
	w.path.SetText(filepath.Join(filepath.Dir(cfgDefault), "netdesk.db"))
	browse := widget.NewButtonWithIcon("", theme.FolderOpenIcon(), func() {
		a.fileSave(w.d.W, "netdesk.db", func(u fyne.URIWriteCloser, err error) {
			if err == nil && u != nil {
				p := u.URI().Path()
				u.Close()
				// Il dialogo crea un file vuoto: lo toglie, lo crea dbsetup con i permessi giusti.
				if st, err := os.Stat(p); err == nil && st.Size() == 0 {
					os.Remove(p)
				}
				w.path.SetText(p)
			}
		})
	})
	w.sqliteBox = container.NewVBox(widget.NewForm(widget.NewFormItem("File", container.NewBorder(nil, nil, nil, browse, w.path))),
		hint("Il file e la sua cartella saranno leggibili solo da te (permessi 0600 e 0700)."))
	w.host = widget.NewEntry()
	w.host.SetText("localhost")
	w.port = widget.NewEntry()
	w.name = widget.NewEntry()
	w.name.SetText("netdesk")
	w.user = widget.NewEntry()
	w.user.SetText("netdesk")
	w.pass = widget.NewPasswordEntry()
	w.pass2 = widget.NewPasswordEntry()
	w.gen = widget.NewButtonWithIcon("Genera", theme.ViewRefreshIcon(), func() {
		p := newPassword()
		w.pass.SetText(p)
		w.pass2.SetText(p)
		w.generated = true
	})
	w.pass.OnChanged = func(string) { w.generated = false }
	w.tls = widget.NewSelect(nil, nil)
	w.userHost = widget.NewEntry()
	w.userHost.SetText("%")
	w.userHostBox = container.NewVBox(widget.NewForm(widget.NewFormItem("Collegamento da", w.userHost)),
		hint("MySQL: da quali host l'utente può collegarsi; % = da ovunque, oppure l'indirizzo del server NetDesk."))
	w.adminUser = widget.NewEntry()
	w.adminPass = widget.NewPasswordEntry()
	w.vault = newVaultBox()
	w.vault.box.Hide()
	w.saveAdmin = widget.NewCheck("Salva la password dell'amministratore (cifrata, serve per cambiare poi le password)", func(on bool) {
		if on {
			w.vault.setConfig(strings.TrimSpace(w.cfgPath.Text))
			w.vault.box.Show()
		} else {
			w.vault.box.Hide()
		}
	})
	w.adminBox = container.NewVBox(widget.NewForm(
		widget.NewFormItem("Amministratore", w.adminUser),
		widget.NewFormItem("Password", w.adminPass)), w.saveAdmin, w.vault.box)
	w.create = widget.NewCheck("Crea database e utente sul server (serve un amministratore)", func(on bool) {
		if on {
			w.adminBox.Show()
		} else {
			w.adminBox.Hide()
		}
	})
	w.create.SetChecked(true)
	w.serverBox = container.NewVBox(
		widget.NewForm(
			widget.NewFormItem("Server", container.NewBorder(nil, nil, nil, container.NewHBox(widget.NewLabel("Porta"), sized(w.port, 80)), w.host)),
			widget.NewFormItem("Database", w.name),
			widget.NewFormItem("Utente NetDesk", w.user),
			widget.NewFormItem("Password", container.NewBorder(nil, nil, nil, w.gen, w.pass)),
			widget.NewFormItem("Ripeti", w.pass2),
			widget.NewFormItem("Cifratura", w.tls),
		),
		w.userHostBox,
		w.create, w.adminBox,
		hint("Database e utente si creano solo se mancano. Un database che contiene tabelle di altri programmi non viene toccato."))

	// 3. Configurazione.
	w.cfgPath = widget.NewEntry()
	w.cfgPath.SetText(cfgDefault)
	w.cfgPath.OnChanged = func(string) {
		if w.saveAdmin.Checked {
			w.vault.setConfig(strings.TrimSpace(w.cfgPath.Text))
		}
		if p, err := w.plan(); err == nil && w.step == 2 {
			w.summary.SetText(w.summaryText(p))
		}
	}
	w.writeCfg = widget.NewCheck("Scrivi la connessione nella configurazione", nil)
	w.writeCfg.SetChecked(true)
	w.summary = widget.NewLabel("")
	w.summary.Wrapping = fyne.TextWrapWord

	// 4. Creazione.
	w.log = widget.NewLabel("")
	w.log.Wrapping = fyne.TextWrapWord

	w.msg = widget.NewLabel("")
	w.msg.Wrapping = fyne.TextWrapWord
	w.msg.Importance = widget.DangerImportance

	w.pages = []fyne.CanvasObject{
		container.NewVBox(widget.NewLabelWithStyle("Dove tenere i dati di NetDesk?", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), w.kind, w.kindHelp),
		container.NewVBox(w.sqliteBox, w.serverBox),
		container.NewVBox(widget.NewForm(widget.NewFormItem("Configurazione", w.cfgPath)), w.writeCfg, widget.NewSeparator(), w.summary),
		container.NewVScroll(w.log),
	}
	w.body = container.NewStack()
	w.back = widget.NewButtonWithIcon("Indietro", theme.NavigateBackIcon(), func() { w.show(w.step - 1) })
	w.next = widget.NewButtonWithIcon("Avanti", theme.NavigateNextIcon(), w.forward)
	w.next.Importance = widget.HighImportance
	w.doneB = widget.NewButtonWithIcon("Apri il database", theme.ConfirmIcon(), w.open)
	w.doneB.Importance = widget.HighImportance
	w.cancelB = widget.NewButton("Annulla", func() { w.d.Hide() })
	w.existing = widget.NewButtonWithIcon("Ho già un database o un server…", theme.ComputerIcon(), func() {
		w.d.Hide()
		a.connectDialog()
	})
	w.existing.Importance = widget.LowImportance
	w.stepLabel = widget.NewLabel("")
	w.stepLabel.TextStyle = fyne.TextStyle{Bold: true}
	w.stepLabel.Importance = widget.HighImportance
	buttons := container.NewHBox(w.existing, layout.NewSpacer(), w.cancelB, w.back, w.next, w.doneB)
	w.d = a.newModal(nil, "Nuovo database", container.NewBorder(w.stepLabel, container.NewVBox(w.msg, buttons), nil, nil, w.body))
	w.d.Resize(fyne.NewSize(640, 520))
	w.kind.SetSelected(dbKinds[0].label)
	w.show(0)
	w.d.Show()
	return w
}

func hint(s string) *widget.Label {
	l := widget.NewLabel(s)
	l.Wrapping = fyne.TextWrapWord
	l.TextStyle = fyne.TextStyle{Italic: true}
	return l
}

func sized(o fyne.CanvasObject, wd float32) fyne.CanvasObject {
	return container.NewGridWrap(fyne.NewSize(wd, o.MinSize().Height), o)
}

func (w *dbWizard) driver() string {
	for _, k := range dbKinds {
		if k.label == w.kind.Selected {
			return k.driver
		}
	}
	return ""
}

func (w *dbWizard) kindChanged() {
	if w.port == nil {
		return
	}
	d := w.driver()
	if d == dbsetup.SQLite {
		w.serverBox.Hide()
		w.sqliteBox.Show()
		return
	}
	w.sqliteBox.Hide()
	w.serverBox.Show()
	w.port.SetText(strconv.Itoa(dbsetup.DefaultPort(d)))
	w.userHostBox.Hidden = d != dbsetup.MySQL
	w.userHostBox.Refresh()
	if d == dbsetup.Postgres {
		w.tls.Options = []string{"disable", "prefer", "require", "verify-ca", "verify-full"}
		w.tls.SetSelected("prefer")
		if w.adminUser.Text == "" || w.adminUser.Text == "root" {
			w.adminUser.SetText("postgres")
		}
	} else {
		w.tls.Options = []string{"false", "preferred", "true", "skip-verify"}
		w.tls.SetSelected("preferred")
		if w.adminUser.Text == "" || w.adminUser.Text == "postgres" {
			w.adminUser.SetText("root")
		}
	}
	w.tls.Refresh()
}

// plan legge i campi.
func (w *dbWizard) plan() (dbsetup.Plan, error) {
	p := dbsetup.Plan{Driver: w.driver()}
	if p.Driver == dbsetup.SQLite {
		p.Path = strings.TrimSpace(w.path.Text)
		return p, p.Validate()
	}
	p.Host, p.Name, p.User = strings.TrimSpace(w.host.Text), strings.TrimSpace(w.name.Text), strings.TrimSpace(w.user.Text)
	port, err := strconv.Atoi(strings.TrimSpace(w.port.Text))
	if err != nil {
		return p, fmt.Errorf("porta non valida %q", w.port.Text)
	}
	p.Port, p.Password, p.TLS = port, w.pass.Text, w.tls.Selected
	if w.pass.Text != w.pass2.Text {
		return p, fmt.Errorf("le due password non coincidono")
	}
	if p.Driver == dbsetup.MySQL {
		p.UserHost = strings.TrimSpace(w.userHost.Text)
	}
	if w.create.Checked {
		p.CreateOnServer, p.AdminUser, p.AdminPassword = true, strings.TrimSpace(w.adminUser.Text), w.adminPass.Text
	}
	return p, p.Validate()
}

func (w *dbWizard) show(step int) {
	if step < 0 || step >= len(w.pages) {
		return
	}
	w.step = step
	w.msg.SetText("")
	w.stepLabel.SetText(fmt.Sprintf("Passo %d di 4: %s", step+1, []string{"tipo", "parametri", "configurazione", "creazione"}[step]))
	w.existing.Hidden = step != 0
	w.existing.Refresh()
	w.body.Objects = []fyne.CanvasObject{w.pages[step]}
	w.body.Refresh()
	w.back.Hidden = step == 0 || step == 3
	w.next.Hidden = step == 3
	w.doneB.Hidden = step != 3 || w.result == nil
	w.cancelB.SetText("Annulla")
	if step == 3 {
		w.cancelB.SetText("Chiudi")
	}
	w.next.SetText("Avanti")
	if step == 2 {
		w.next.SetText("Crea")
	}
	w.back.Refresh()
	w.next.Refresh()
	w.doneB.Refresh()
}

func (w *dbWizard) forward() {
	switch w.step {
	case 0:
		if w.driver() == "" {
			w.msg.SetText("Scegliere un tipo di database.")
			return
		}
	case 1:
		p, err := w.plan()
		if err != nil {
			w.msg.SetText(err.Error())
			return
		}
		if p.CreateOnServer && w.saveAdmin.Checked {
			if _, err := w.vault.key(); err != nil {
				w.msg.SetText(err.Error())
				return
			}
		}
		w.summary.SetText(w.summaryText(p))
	case 2:
		if w.writeCfg.Checked && strings.TrimSpace(w.cfgPath.Text) == "" {
			w.msg.SetText("Indicare il file di configurazione.")
			return
		}
		w.run()
		return
	}
	w.show(w.step + 1)
}

func (w *dbWizard) summaryText(p dbsetup.Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Connessione: %s\n", store.RedactDSN(p.DSN()))
	if p.CreateOnServer {
		fmt.Fprintf(&b, "Sul server, come %s: crea il database %s e l'utente %s se mancano.\n", p.AdminUser, p.Name, p.User)
	} else if p.Driver != dbsetup.SQLite {
		fmt.Fprintf(&b, "Database %s e utente %s devono già esistere.\n", p.Name, p.User)
	}
	if p.CreateOnServer && w.saveAdmin.Checked {
		fmt.Fprintf(&b, "La password di %s viene salvata cifrata in %s.\n", p.AdminUser, w.vault.file)
	}
	if w.generated {
		b.WriteString("La password generata resta solo nella configurazione (leggibile solo da te).\n")
	}
	cfg := strings.TrimSpace(w.cfgPath.Text)
	if c, err := config.Load(cfg); err == nil {
		if _, err := os.Stat(cfg); err == nil {
			fmt.Fprintf(&b, "La configurazione esiste: cambia solo il database (ora %s), il resto resta.\n", store.RedactDSN(c.Database.DSN))
		} else {
			b.WriteString("La configurazione non esiste: viene creata dall'esempio.\n")
		}
	}
	return b.String()
}

func (w *dbWizard) run() {
	p, err := w.plan()
	if err != nil {
		w.msg.SetText(err.Error())
		return
	}
	cfgPath := strings.TrimSpace(w.cfgPath.Text)
	write := w.writeCfg.Checked
	var key creds.Key
	save := p.CreateOnServer && w.saveAdmin.Checked
	if save {
		// L'archivio dipende dalla configurazione scelta al passo 3.
		w.vault.setConfig(cfgPath)
		if key, err = w.vault.key(); err != nil {
			w.msg.SetText(err.Error())
			return
		}
	}
	credFile := w.vault.file
	w.result = nil
	w.log.SetText("Creazione in corso…\n")
	w.show(3)
	w.cancelB.Disable()
	var lines []string
	add := func(s string) {
		lines = append(lines, s)
		text := strings.Join(lines, "\n")
		w.a.ui(func() { w.log.SetText(text) })
	}
	work := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		res, err := dbsetup.Create(ctx, p, add)
		if err == nil && save {
			if serr := dbsetup.SaveAdmin(credFile, key, dbsetup.AdminEntry(p)); serr != nil {
				add("Attenzione: password dell'amministratore non salvata: " + oneLine(serr.Error()))
			} else {
				add("password di " + p.AdminUser + " salvata cifrata in " + credFile)
			}
		}
		created := ""
		if err == nil && write {
			var isNew bool
			if isNew, err = config.SetDSN(cfgPath, res.DSN); err == nil {
				created = cfgPath
				if isNew {
					add("configurazione creata: " + cfgPath)
				} else {
					add("configurazione aggiornata: " + cfgPath)
				}
			} else {
				err = fmt.Errorf("database pronto, ma configurazione non scritta: %w", err)
			}
		}
		w.a.ui(func() {
			w.cancelB.Enable()
			if err != nil {
				add("Errore: " + oneLine(err.Error()))
				w.msg.SetText("Creazione non riuscita: torna indietro per correggere.")
				w.back.Show()
				return
			}
			w.result = res
			w.created = created
			switch {
			case res.Existing:
				add("\nIl database era già di NetDesk: schema aggiornato, nessun dato toccato.")
			default:
				add("\nDatabase vuoto pronto.")
			}
			if !write {
				add("Configurazione non modificata. Connessione da usare (database.dsn):\n" + res.DSN)
			} else {
				add("Prossimi passi: aggiungere le sorgenti nella configurazione e avviare una scansione (Guida, F1: Avvio rapido).")
				w.doneB.Show()
			}
		})
	}
	if w.a.Sync {
		work()
	} else {
		go work()
	}
}

// open si collega al database appena creato.
func (w *dbWizard) open() {
	if w.created == "" {
		return
	}
	w.doneB.Disable()
	w.a.ConnectWith(ConnectParams{Mode: ModeLocal, ConfigPath: w.created}, func(err error) {
		w.doneB.Enable()
		if err != nil {
			w.msg.SetText("Apertura non riuscita: " + oneLine(err.Error()))
			return
		}
		w.d.Hide()
	})
}

// newPassword genera una password di 24 caratteri senza simboli ambigui.
func newPassword() string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 24)
	rand.Read(b)
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}
