package gui

// Archivio cifrato delle credenziali e cambio delle password del database.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"errors"
	"fmt"
	"os"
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
)

// vaultBox chiede come aprire l'archivio cifrato delle credenziali: la
// passphrase (il codice di sicurezza; da ripetere se l'archivio non esiste
// ancora) oppure niente, se la configurazione indica un file di chiave.
type vaultBox struct {
	file, keyFile string
	pass, pass2   *widget.Entry
	info          *widget.Label
	passForm      *widget.Form
	repeatForm    *widget.Form
	box           *fyne.Container
}

func newVaultBox() *vaultBox {
	v := &vaultBox{pass: widget.NewPasswordEntry(), pass2: widget.NewPasswordEntry()}
	v.pass.SetPlaceHolder("codice di sicurezza dell'archivio")
	v.info = hint("")
	v.passForm = widget.NewForm(widget.NewFormItem("Passphrase", v.pass))
	v.repeatForm = widget.NewForm(widget.NewFormItem("Ripeti", v.pass2))
	v.box = container.NewVBox(v.passForm, v.repeatForm, v.info)
	return v
}

// setConfig aggiorna i campi per la configurazione cfgPath.
func (v *vaultBox) setConfig(cfgPath string) {
	file, keyFile, err := config.CredentialsFor(cfgPath)
	if err != nil {
		v.file, v.keyFile = "", ""
		v.info.SetText("Configurazione non leggibile: " + oneLine(err.Error()))
		return
	}
	v.file, v.keyFile = file, keyFile
	_, statErr := os.Stat(file)
	exists := statErr == nil
	switch {
	case keyFile != "":
		v.passForm.Hide()
		v.repeatForm.Hide()
		v.info.SetText("Archivio " + file + ": si apre con il file di chiave " + keyFile + ".")
	case exists:
		v.passForm.Show()
		v.repeatForm.Hide()
		v.info.SetText("Archivio " + file + ": serve la sua passphrase.")
	default:
		v.passForm.Show()
		v.repeatForm.Show()
		v.info.SetText("L'archivio " + file + " non esiste: viene creato, cifrato con questa passphrase. Senza passphrase non si apre: conservala.")
	}
}

// key restituisce la chiave e verifica che apra l'archivio (se esiste).
func (v *vaultBox) key() (creds.Key, error) {
	if v.file == "" {
		return creds.Key{}, errors.New("archivio delle credenziali non determinato")
	}
	k := creds.Key{KeyFile: v.keyFile}
	if v.keyFile == "" {
		k.Passphrase = v.pass.Text
		if k.Passphrase == "" {
			return k, errors.New("serve la passphrase delle credenziali")
		}
		if _, err := os.Stat(v.file); errors.Is(err, os.ErrNotExist) && v.pass2.Text != k.Passphrase {
			return k, errors.New("le due passphrase non coincidono")
		}
	}
	if err := k.Check(); err != nil {
		return k, err
	}
	if _, err := creds.Load(v.file, k); err != nil {
		return k, errors.New("archivio delle credenziali: " + oneLine(err.Error()))
	}
	return k, nil
}

// dbPassDialog tiene i campi del dialogo (per i test).
type dbPassDialog struct {
	vault                                   *vaultBox
	account                                 *widget.RadioGroup
	adminUser, adminPass, newPass, newPass2 *widget.Entry
	saveAdmin                               *widget.Check
	adminBox                                *fyne.Container
	msg, log                                *widget.Label
	run                                     *widget.Button
}

// dbPasswordDialog cambia la password dell'utente di NetDesk o quella
// dell'amministratore del database in uso. Restituisce nil se il database
// in uso non ha password da cambiare (remoto o SQLite).
func (a *App) dbPasswordDialog() *dbPassDialog {
	if a.conn.Mode != ModeLocal || a.conn.ConfigPath == "" {
		a.showInfo("Password del database",
			"Connessi a un server NetDesk remoto: la password del database si cambia sul server, con\n\n  netdesk db password")
		return nil
	}
	cfgPath := a.conn.ConfigPath
	cfg, err := config.Load(cfgPath)
	if err != nil {
		a.showError(err)
		return nil
	}
	p, err := dbsetup.PlanFromDSN(cfg.Database.DSN)
	if err != nil {
		a.showInfo("Password del database", "Il database in uso è SQLite: è un file senza password, lo proteggono i permessi (0600).")
		return nil
	}
	vb := newVaultBox()
	vb.setConfig(cfgPath)

	labels := []string{"Utente di NetDesk (" + p.User + ")", "Amministratore salvato"}
	account := widget.NewRadioGroup(labels, nil)
	account.Required = true
	account.SetSelected(labels[0])

	adminUser := widget.NewEntry()
	adminUser.SetPlaceHolder("vuoto = quello salvato nell'archivio")
	adminPass := widget.NewPasswordEntry()
	saveAdmin := widget.NewCheck("Salva l'amministratore nell'archivio (cifrato)", nil)
	adminBox := container.NewVBox(widget.NewForm(
		widget.NewFormItem("Amministratore", adminUser),
		widget.NewFormItem("Password", adminPass)), saveAdmin)
	account.OnChanged = func(s string) {
		adminBox.Hidden = s == labels[1]
		adminBox.Refresh()
	}

	newPass, newPass2 := widget.NewPasswordEntry(), widget.NewPasswordEntry()
	generated := false
	gen := widget.NewButtonWithIcon("Genera", theme.ViewRefreshIcon(), func() {
		pw := newPassword()
		newPass.SetText(pw)
		newPass2.SetText(pw)
		generated = true
	})
	newPass.OnChanged = func(string) { generated = false }

	msg := widget.NewLabel("")
	msg.Wrapping = fyne.TextWrapWord
	msg.Importance = widget.DangerImportance
	logL := widget.NewLabel("")
	logL.Wrapping = fyne.TextWrapWord

	var d *modal
	var runB, closeB *widget.Button
	run := func() {
		msg.SetText("")
		if newPass.Text == "" || newPass.Text != newPass2.Text {
			msg.SetText("La nuova password è vuota o le due non coincidono.")
			return
		}
		key, err := vb.key()
		if err != nil {
			msg.SetText(err.Error())
			return
		}
		c := dbsetup.PasswordChange{Account: dbsetup.AccountNetDesk, NewPassword: newPass.Text, Key: key, SaveAdmin: saveAdmin.Checked}
		if account.Selected == labels[1] {
			c.Account = dbsetup.AccountAdmin
		}
		saved, err := dbsetup.LoadAdmin(vb.file, key)
		if err != nil {
			msg.SetText(oneLine(err.Error()))
			return
		}
		user := strings.TrimSpace(adminUser.Text)
		switch {
		case saved != nil && (user == "" || user == saved.Username) && (c.Account == dbsetup.AccountAdmin || adminPass.Text == ""):
			c.Admin, c.SaveAdmin = *saved, true
		case c.Account == dbsetup.AccountAdmin:
			msg.SetText("Nessun amministratore salvato nell'archivio: salvalo prima, cambiando la password dell'utente di NetDesk con «Salva l'amministratore».")
			return
		case user == "" || adminPass.Text == "":
			msg.SetText("Nessun amministratore salvato: indica nome e password dell'amministratore.")
			return
		default:
			c.Admin = creds.Entry{Kind: dbsetup.AdminKind, Username: user, Secret: adminPass.Text}
		}
		runB.Disable()
		closeB.Disable()
		var lines []string
		add := func(f string, args ...any) {
			lines = append(lines, fmt.Sprintf(f, args...))
			text := strings.Join(lines, "\n")
			a.ui(func() { logL.SetText(text) })
		}
		work := func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			err := dbsetup.ChangePassword(ctx, cfgPath, c, add)
			a.ui(func() {
				closeB.Enable()
				if err != nil {
					runB.Enable()
					msg.SetText("Cambio non riuscito: " + oneLine(err.Error()))
					return
				}
				switch {
				case c.Account == dbsetup.AccountAdmin:
					add("Password dell'amministratore cambiata e salvata (cifrata).")
				case generated:
					add("Password dell'utente di NetDesk cambiata: generata, resta solo nella configurazione (leggibile solo da te).")
				default:
					add("Password dell'utente di NetDesk cambiata.")
				}
				newPass.SetText("")
				newPass2.SetText("")
				adminPass.SetText("")
				vb.pass.SetText("")
				vb.pass2.SetText("")
				vb.setConfig(cfgPath)
				if c.Account == dbsetup.AccountNetDesk {
					// Le connessioni nuove devono usare la nuova DSN.
					a.ConnectWith(a.conn, nil)
					add("Riconnessione con la nuova password. Altri processi NetDesk (netdesk serve, timer) vanno riavviati.")
				}
			})
		}
		if a.Sync {
			work()
		} else {
			go work()
		}
	}
	runB = widget.NewButtonWithIcon("Cambia", theme.ConfirmIcon(), run)
	runB.Importance = widget.HighImportance
	closeB = widget.NewButton("Chiudi", func() { d.Hide() })

	body := container.NewVBox(
		hint(fmt.Sprintf("Database %s %s su %s. Serve il codice di sicurezza dell'archivio delle credenziali (passphrase) o il suo file di chiave.", p.Driver, p.Name, p.Host)),
		widget.NewLabelWithStyle("Codice di sicurezza", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		vb.box,
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Password da cambiare", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		account,
		adminBox,
		widget.NewForm(
			widget.NewFormItem("Nuova password", container.NewBorder(nil, nil, nil, gen, newPass)),
			widget.NewFormItem("Ripeti", newPass2)),
		hint("La password si cambia sul server e si verifica; se poi non si può registrare (configurazione o archivio), sul server torna quella di prima."),
		logL,
	)
	d = a.newModal(nil, "Password del database",
		container.NewBorder(nil, container.NewVBox(msg, container.NewHBox(layout.NewSpacer(), closeB, runB)), nil, nil, container.NewVScroll(body)))
	d.Resize(fyne.NewSize(620, 640))
	d.Show()
	return &dbPassDialog{vault: vb, account: account, adminUser: adminUser, adminPass: adminPass, newPass: newPass, newPass2: newPass2,
		saveAdmin: saveAdmin, adminBox: adminBox, msg: msg, log: logL, run: runB}
}
