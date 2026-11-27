package gui

// Gestione dell'archivio cifrato delle credenziali dalla GUI (solo in
// locale: in remoto le credenziali sono del server e non viaggiano).
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/dbsetup"
	"netdesk/internal/ops"
)

func layoutSpacer() fyne.CanvasObject { return layout.NewSpacer() }

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// credKindList sono i tipi di credenziale proposti.
func credKindList() []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range ops.Kinds {
		if k.CredKind != "" && !seen[k.CredKind] {
			seen[k.CredKind] = true
			out = append(out, k.CredKind)
		}
	}
	sort.Strings(out)
	return out
}

// credHints spiega cosa mettere per ogni tipo.
var credHints = map[string]string{
	"ssh":      "Utente e password, oppure chiave privata (extra: key_file=percorso, passphrase nel segreto).",
	"snmp":     "SNMPv2c: solo la community come segreto. SNMPv3: utente, password di autenticazione e (sotto) quella di cifratura; extra: auth_proto=SHA256, priv_proto=AES.",
	"proxmox":  "Token API: utente = token id (utente@realm!nome), segreto = valore del token.",
	"vsphere":  "Utente (es. lettore@vsphere.local) e password.",
	"ldap":     "Bind DN (o utente@dominio per AD) e password.",
	"dns":      "TSIG: utente = nome della chiave, segreto = chiave in base64; extra: algorithm=hmac-sha256.",
	"opnsense": "Chiave API come utente e segreto API.",
	"arista":   "Utente e password eAPI (sola lettura).",
}

var credNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// credsWindow tiene i campi della finestra (per i test).
type credsWindow struct {
	m     *modal
	list  *widget.List
	names []string
	vault *creds.Vault
	key   creds.Key
	file  string
	sel   int
}

// credsDialog apre l'archivio e ne mostra le credenziali, senza segreti.
func (a *App) credsDialog() {
	a.unlockVault(true, func(k creds.Key, v *creds.Vault) { a.showCreds(k, v) })
}

func (a *App) showCreds(k creds.Key, v *creds.Vault) *credsWindow {
	file, _, _ := config.CredentialsFor(a.be.ConfigPath())
	w := &credsWindow{vault: v, key: k, file: file, sel: -1}
	refresh := func() {
		w.names = v.Names()
		w.sel = -1
		w.list.UnselectAll()
		w.list.Refresh()
	}
	w.list = widget.NewList(func() int { return len(w.names) },
		func() fyne.CanvasObject {
			return container.NewHBox(widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), widget.NewLabel(""))
		},
		func(i widget.ListItemID, o fyne.CanvasObject) {
			c := o.(*fyne.Container)
			c.Objects[0].(*widget.Label).SetText(w.names[i])
			c.Objects[1].(*widget.Label).SetText(v.Entries[w.names[i]].Redact())
		})
	w.list.OnSelected = func(i widget.ListItemID) { w.sel = i }
	selected := func() (string, bool) {
		if w.sel < 0 || w.sel >= len(w.names) {
			a.showInfo("Credenziali", "Scegli prima una credenziale dall'elenco.")
			return "", false
		}
		return w.names[w.sel], true
	}
	add := widget.NewButtonWithIcon("Nuova…", theme.ContentAddIcon(), func() { a.credEditDialog(w, "", refresh) })
	mod := widget.NewButtonWithIcon("Modifica…", theme.DocumentCreateIcon(), func() {
		if n, ok := selected(); ok {
			if v.Entries[n].Kind == dbsetup.AdminKind {
				a.showInfo("Credenziali", "L'amministratore del database si cambia da File › Password del database.")
				return
			}
			a.credEditDialog(w, n, refresh)
		}
	})
	del := widget.NewButtonWithIcon("Elimina", theme.DeleteIcon(), func() {
		n, ok := selected()
		if !ok {
			return
		}
		msg := fmt.Sprintf("La credenziale %s viene tolta dall'archivio.", n)
		if users := a.sourcesUsing(n); len(users) > 0 {
			msg += "\nLa usano le sorgenti: " + strings.Join(users, ", ") + " (senza, non funzioneranno)."
		}
		a.showConfirm("Eliminare la credenziale?", msg, func(yes bool) {
			if !yes {
				return
			}
			e := v.Entries[n]
			delete(v.Entries, n)
			if err := creds.Save(file, k, v); err != nil {
				v.Entries[n] = e
				a.showError(err)
				return
			}
			refresh()
		})
	})
	var m *modal
	closeB := widget.NewButton("Chiudi", func() { m.Hide() })
	lock := widget.NewButtonWithIcon("Blocca", theme.VisibilityOffIcon(), func() {
		a.vaultKey = nil
		m.Hide()
	})
	how := "passphrase"
	if k.KeyFile != "" {
		how = "file di chiave " + k.KeyFile
	}
	m = a.newModal(nil, "Credenziali", container.NewBorder(
		hint("Archivio cifrato "+file+" (si apre con "+how+"). I segreti non si mostrano: si possono solo sostituire."),
		container.NewHBox(add, mod, del, layoutSpacer(), lock, closeB), nil, nil, w.list))
	m.Resize(fyne.NewSize(720, 480))
	m.Show()
	w.m = m
	refresh()
	return w
}

// sourcesUsing elenca le sorgenti locali che usano la credenziale.
func (a *App) sourcesUsing(name string) []string {
	c, err := config.Load(a.be.ConfigPath())
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range c.Sources {
		if s.Credential == name {
			out = append(out, s.Name)
		}
	}
	return out
}

// credEdit tiene i campi del dialogo (per i test).
type credEdit struct {
	m                        *modal
	name, user, secret, priv *widget.Entry
	extra                    *widget.Entry
	kind                     *widget.Select
	msg                      *widget.Label
	save                     *widget.Button
}

// credEditDialog crea (name vuoto) o modifica una credenziale.
func (a *App) credEditDialog(w *credsWindow, name string, saved func()) *credEdit {
	v := w.vault
	e := &credEdit{name: widget.NewEntry(), user: widget.NewEntry(), secret: widget.NewPasswordEntry(), priv: widget.NewPasswordEntry(),
		extra: widget.NewMultiLineEntry()}
	e.extra.SetPlaceHolder("chiave=valore, una per riga")
	e.extra.SetMinRowsVisible(3)
	kh := hint("")
	privRow := widget.NewFormItem("Password di cifratura", e.priv)
	e.kind = widget.NewSelect(credKindList(), func(k string) { kh.SetText(credHints[k]) })
	old, editing := v.Entries[name]
	if editing {
		e.name.SetText(name)
		e.name.Disable()
		e.kind.SetSelected(old.Kind)
		e.user.SetText(old.Username)
		e.secret.SetPlaceHolder("vuoto = invariato")
		e.priv.SetPlaceHolder("vuoto = invariata")
		var keys []string
		for k := range old.Extra {
			if k != "priv_secret" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		var lines []string
		for _, k := range keys {
			lines = append(lines, k+"="+old.Extra[k])
		}
		e.extra.SetText(strings.Join(lines, "\n"))
	} else {
		e.kind.SetSelectedIndex(0)
	}
	e.msg = widget.NewLabel("")
	e.msg.Importance = widget.DangerImportance
	e.msg.Wrapping = fyne.TextWrapWord
	form := widget.NewForm(
		widget.NewFormItem("Nome", e.name),
		widget.NewFormItem("Tipo", container.NewVBox(e.kind, kh)),
		widget.NewFormItem("Utente", e.user),
		widget.NewFormItem("Segreto", e.secret),
		privRow,
		widget.NewFormItem("Extra", e.extra),
	)
	e.save = widget.NewButtonWithIcon("Salva", theme.DocumentSaveIcon(), func() {
		n := strings.TrimSpace(e.name.Text)
		if !credNameRe.MatchString(n) {
			e.msg.SetText("Nome non valido: lettere, cifre, punto, trattino e trattino basso.")
			return
		}
		if _, exists := v.Entries[n]; exists && !editing {
			e.msg.SetText("Esiste già una credenziale " + n + ": scegli un altro nome o modificala.")
			return
		}
		if e.kind.Selected == "" {
			e.msg.SetText("Scegli il tipo.")
			return
		}
		ne := creds.Entry{Kind: e.kind.Selected, Username: strings.TrimSpace(e.user.Text), Secret: e.secret.Text}
		if editing && ne.Secret == "" {
			ne.Secret = old.Secret
		}
		for i, l := range strings.Split(e.extra.Text, "\n") {
			l = strings.TrimSpace(l)
			if l == "" {
				continue
			}
			k, val, ok := strings.Cut(l, "=")
			k, val = strings.TrimSpace(k), strings.TrimSpace(val)
			if !ok || k == "" {
				e.msg.SetText(fmt.Sprintf("Extra, riga %d: serve chiave=valore.", i+1))
				return
			}
			if k == "priv_secret" {
				e.msg.SetText("priv_secret va nel campo «Password di cifratura», non tra gli extra.")
				return
			}
			if ne.Extra == nil {
				ne.Extra = map[string]string{}
			}
			ne.Extra[k] = val
		}
		priv := e.priv.Text
		if editing && priv == "" {
			priv = old.Extra["priv_secret"]
		}
		if priv != "" {
			if ne.Extra == nil {
				ne.Extra = map[string]string{}
			}
			ne.Extra["priv_secret"] = priv
		}
		if ne.Secret == "" && ne.Extra["key_file"] == "" {
			e.msg.SetText("Manca il segreto (password, token o community).")
			return
		}
		if ne.Secret != "" && strings.ContainsAny(ne.Secret, "\r\n") {
			e.msg.SetText("Il segreto non può contenere a capo.")
			return
		}
		prev, had := v.Entries[n]
		v.Entries[n] = ne
		if err := creds.Save(w.file, w.key, v); err != nil {
			if had {
				v.Entries[n] = prev
			} else {
				delete(v.Entries, n)
			}
			e.msg.SetText(oneLine(err.Error()))
			return
		}
		e.m.Hide()
		if saved != nil {
			saved()
		}
	})
	e.save.Importance = widget.HighImportance
	cancel := widget.NewButton("Annulla", func() { e.m.Hide() })
	title := "Nuova credenziale"
	if editing {
		title = "Credenziale " + name
	}
	e.m = a.newModal(nil, title, container.NewBorder(nil, container.NewVBox(e.msg, buttonsRow(cancel, e.save)), nil, nil,
		container.NewVScroll(form)))
	e.m.Resize(fyne.NewSize(620, 520))
	e.m.Show()
	return e
}

// keygenDialog crea un file di chiave X25519 e, se richiesto, ci cifra
// l'archivio al posto della passphrase (configurazione aggiornata).
func (a *App) keygenDialog() {
	if a.be == nil || a.be.ConfigPath() == "" {
		a.showInfo("File di chiave", "Il file di chiave si crea sul computer che usa le credenziali (in remoto: netdesk creds keygen sul server).")
		return
	}
	cfgPath := a.be.ConfigPath()
	file, keyFile, err := config.CredentialsFor(cfgPath)
	if err != nil {
		a.showError(err)
		return
	}
	if keyFile != "" {
		a.showInfo("File di chiave", "L'archivio usa già il file di chiave "+keyFile+".")
		return
	}
	path := widget.NewEntry()
	path.SetText(filepath.Join(filepath.Dir(cfgPath), "netdesk.key"))
	use := widget.NewCheck("Usalo per l'archivio delle credenziali al posto della passphrase", nil)
	use.SetChecked(true)
	msg := widget.NewLabel("")
	msg.Importance = widget.DangerImportance
	msg.Wrapping = fyne.TextWrapWord
	var m *modal
	create := widget.NewButtonWithIcon("Crea", theme.ConfirmIcon(), func() {
		p := strings.TrimSpace(path.Text)
		if p == "" {
			msg.SetText("Indica dove creare il file.")
			return
		}
		if fileExists(p) {
			msg.SetText(p + " esiste già: non lo sovrascrivo.")
			return
		}
		if !use.Checked {
			if err := creds.GenerateKeyFile(p); err != nil {
				msg.SetText(oneLine(err.Error()))
				return
			}
			m.Hide()
			a.showInfo("File di chiave", "Creato "+p+" (permessi 0600). Conservane una copia sicura.")
			return
		}
		a.unlockVault(true, func(_ creds.Key, v *creds.Vault) {
			if err := switchToKeyFile(cfgPath, file, v, p); err != nil {
				msg.SetText(oneLine(err.Error()))
				return
			}
			a.vaultKey = nil
			m.Hide()
			a.showInfo("File di chiave", "Creato "+p+" (permessi 0600): l'archivio "+file+" ora si apre con questo file, non più con la passphrase. Conservane una copia sicura: senza, le credenziali non si recuperano.")
		})
	})
	create.Importance = widget.HighImportance
	cancel := widget.NewButton("Annulla", func() { m.Hide() })
	m = a.newModal(nil, "File di chiave", container.NewBorder(
		hint("Un file di chiave apre l'archivio senza passphrase: serve per le scansioni pianificate e per netdesk serve. Chi lo legge legge le credenziali: tienilo con permessi 0600."),
		container.NewVBox(msg, buttonsRow(cancel, create)), nil, nil,
		container.NewVBox(widget.NewForm(widget.NewFormItem("File", path)), use)))
	m.Resize(fyne.NewSize(620, 300))
	m.Show()
}

// switchToKeyFile crea il file di chiave, ci ricifra l'archivio e lo scrive
// nella configurazione; se qualcosa va storto rimette tutto com'era.
func switchToKeyFile(cfgPath, file string, v *creds.Vault, keyPath string) error {
	if err := creds.GenerateKeyFile(keyPath); err != nil {
		return err
	}
	nk := creds.Key{KeyFile: keyPath}
	var backup []byte
	if b, err := os.ReadFile(file); err == nil {
		backup = b
	} else if !errors.Is(err, os.ErrNotExist) {
		os.Remove(keyPath)
		return err
	}
	restore := func() {
		if backup != nil {
			os.WriteFile(file, backup, 0o600)
		} else {
			os.Remove(file)
		}
		os.Remove(keyPath)
	}
	if err := creds.Save(file, nk, v); err != nil {
		restore()
		return err
	}
	if err := config.SetKeyFile(cfgPath, keyPath); err != nil {
		restore()
		return err
	}
	// Verifica: l'archivio si apre con la nuova chiave e ha le stesse voci.
	if v2, err := creds.Load(file, nk); err != nil || len(v2.Entries) != len(v.Entries) {
		config.SetKeyFile(cfgPath, "")
		restore()
		if err == nil {
			err = errors.New("verifica dell'archivio ricifrato non riuscita")
		}
		return err
	}
	return nil
}
