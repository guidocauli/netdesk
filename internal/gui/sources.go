package gui

// Scansioni dalla GUI: sorgenti della configurazione, scansioni puntuali
// su qualsiasi tipo di asset o dispositivo, gestione delle sorgenti.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/collector"
	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/ops"
)

// --- archivio delle credenziali ---

// unlockVault apre l'archivio delle credenziali della configurazione locale
// e chiama done con la chiave e il contenuto. La chiave resta in memoria
// fino alla prossima connessione (Gestione › Blocca le credenziali la dimentica).
// create = l'archivio può non esistere ancora (si crea al primo salvataggio).
func (a *App) unlockVault(create bool, done func(creds.Key, *creds.Vault)) {
	cfgPath := ""
	if a.be != nil {
		cfgPath = a.be.ConfigPath()
	}
	if cfgPath == "" {
		a.showInfo("Credenziali", "Le credenziali si gestiscono sul computer dove sono: con una connessione remota si usano quelle del server.")
		return
	}
	file, keyFile, err := config.CredentialsFor(cfgPath)
	if err != nil {
		a.showError(err)
		return
	}
	try := func(k creds.Key) (*creds.Vault, error) {
		if err := k.Check(); err != nil {
			return nil, err
		}
		return creds.Load(file, k)
	}
	if keyFile != "" {
		k := creds.Key{KeyFile: keyFile}
		v, err := try(k)
		if err != nil {
			a.showError(fmt.Errorf("credenziali: %w", err))
			return
		}
		done(k, v)
		return
	}
	if a.vaultKey != nil {
		if v, err := try(*a.vaultKey); err == nil {
			done(*a.vaultKey, v)
			return
		}
		a.vaultKey = nil
	}
	vb := newVaultBox()
	vb.setConfig(cfgPath)
	msg := widget.NewLabel("")
	msg.Importance = widget.DangerImportance
	msg.Wrapping = fyne.TextWrapWord
	var m *modal
	ok := widget.NewButtonWithIcon("Apri", theme.ConfirmIcon(), func() {
		if !create && !fileExists(file) {
			msg.SetText("L'archivio " + file + " non esiste ancora: aggiungi una credenziale da Gestione › Gestisci le credenziali.")
			return
		}
		k, err := vb.key()
		if err != nil {
			msg.SetText(err.Error())
			return
		}
		v, err := try(k)
		if err != nil {
			msg.SetText(oneLine(err.Error()))
			return
		}
		a.vaultKey = &k
		m.Hide()
		done(k, v)
	})
	ok.Importance = widget.HighImportance
	cancel := widget.NewButton("Annulla", func() { m.Hide() })
	vb.pass.OnSubmitted = func(string) { ok.OnTapped() }
	m = a.newModal(nil, "Credenziali", container.NewBorder(
		hint("Serve la passphrase dell'archivio delle credenziali (il codice di sicurezza)."),
		container.NewVBox(msg, buttonsRow(cancel, ok)), nil, nil, vb.box))
	m.Resize(fyne.NewSize(520, 260))
	m.Show()
	m.Focus(vb.pass)
}

// --- modulo di una sorgente ---

// sourceForm modifica una sorgente: usato per le scansioni puntuali e per
// la gestione delle sorgenti della configurazione.
type sourceForm struct {
	kind     *widget.Select
	desc     *widget.Label
	name     *widget.Entry
	target   *widget.Entry
	targetH  *widget.Label
	profile  *widget.Select
	profRow  *fyne.Container
	cred     *widget.SelectEntry
	credH    *widget.Label
	options  *widget.Entry
	optH     *widget.Label
	insecure *widget.Check
	caFile   *widget.Entry
	enabled  *widget.Check
	credKind map[string]string // credenziali note: nome -> tipo
	box      *fyne.Container
}

func sourceKindLabels() []string {
	var out []string
	for _, k := range ops.Kinds {
		out = append(out, k.Label)
	}
	return out
}

func kindByLabel(l string) ops.KindInfo {
	for _, k := range ops.Kinds {
		if k.Label == l {
			return k
		}
	}
	return ops.KindInfo{}
}

// newSourceForm prepara il modulo; credKind elenca le credenziali note
// (nil = sconosciute: il nome si scrive a mano).
func newSourceForm(credKind map[string]string, withEnabled bool) *sourceForm {
	f := &sourceForm{credKind: credKind}
	f.desc = hint("")
	f.name = widget.NewEntry()
	f.name.SetPlaceHolder("es. lan-ufficio")
	f.target = widget.NewEntry()
	f.targetH = hint("")
	f.profile = widget.NewSelect(nil, nil)
	f.cred = widget.NewSelectEntry(nil)
	f.cred.SetPlaceHolder("nome della credenziale")
	f.credH = hint("")
	f.options = widget.NewMultiLineEntry()
	f.options.SetPlaceHolder("chiave=valore, una per riga")
	f.options.SetMinRowsVisible(3)
	f.optH = hint("")
	f.insecure = widget.NewCheck("Non verificare il certificato TLS (sconsigliato)", nil)
	f.caFile = widget.NewEntry()
	f.caFile.SetPlaceHolder("CA aggiuntiva in PEM (facoltativa)")
	f.enabled = widget.NewCheck("Attiva (inclusa in «tutte le sorgenti»)", nil)
	f.enabled.SetChecked(true)
	f.kind = widget.NewSelect(sourceKindLabels(), func(string) { f.kindChanged() })
	f.profRow = container.NewVBox(f.profile)
	form := widget.NewForm(
		widget.NewFormItem("Tipo", f.kind),
		widget.NewFormItem("", f.desc),
		widget.NewFormItem("Nome", f.name),
		widget.NewFormItem("Destinazione", container.NewVBox(f.target, f.targetH)),
		widget.NewFormItem("Profilo", f.profRow),
		widget.NewFormItem("Credenziale", container.NewVBox(f.cred, f.credH)),
		widget.NewFormItem("Opzioni", container.NewVBox(f.options, f.optH)),
		widget.NewFormItem("TLS", container.NewVBox(f.insecure, f.caFile)),
	)
	f.box = container.NewVBox(form)
	if withEnabled {
		f.box.Add(f.enabled)
	}
	f.kind.SetSelectedIndex(0)
	return f
}

func (f *sourceForm) info() ops.KindInfo { return kindByLabel(f.kind.Selected) }

func (f *sourceForm) kindChanged() {
	k := f.info()
	f.desc.SetText(k.Description)
	f.target.SetPlaceHolder(k.Example)
	f.targetH.SetText(k.Target)
	if len(k.Profiles) > 0 {
		f.profile.Options = k.Profiles
		if f.profile.Selected == "" || !contains(k.Profiles, f.profile.Selected) {
			f.profile.SetSelected(k.Profiles[0])
		}
		f.profile.Refresh()
		f.profRow.Show()
	} else {
		f.profile.ClearSelected()
		f.profRow.Hide()
	}
	var names []string
	for n, kind := range f.credKind {
		if kind == k.CredKind || k.CredKind == "" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	f.cred.SetOptions(names)
	if k.NoCred {
		f.cred.SetText("")
		f.cred.Disable()
	} else {
		f.cred.Enable()
	}
	switch {
	case k.NoCred:
		f.credH.SetText("Non serve.")
	case k.CredKind == "":
		f.credH.SetText("Facoltativa (per Kea: utente e password dell'API).")
	case k.CredNeeded && f.credKind != nil && len(names) == 0:
		f.credH.SetText("Obbligatoria: nessuna credenziale di tipo " + k.CredKind + " nell'archivio, aggiungila da Gestione › Gestisci le credenziali.")
	case k.CredNeeded:
		f.credH.SetText("Obbligatoria, di tipo " + k.CredKind + ".")
	default:
		f.credH.SetText("Facoltativa, di tipo " + k.CredKind + ".")
	}
	if len(k.Options) > 0 {
		f.optH.SetText("Più usate: " + strings.Join(k.Options, ", ") + " (vedi la guida, Sorgenti).")
	} else {
		f.optH.SetText("Nessuna opzione necessaria.")
	}
	tlsKinds := map[string]bool{"proxmox": true, "vsphere": true, "opnsense": true, "arista": true, "ldap": true, "dhcp": true}
	if tlsKinds[k.Kind] {
		f.insecure.Enable()
		f.caFile.Enable()
	} else {
		f.insecure.SetChecked(false)
		f.insecure.Disable()
		f.caFile.Disable()
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// set mostra una sorgente esistente.
func (f *sourceForm) set(s collector.Source) {
	k, _ := ops.Kind(s.Kind)
	f.kind.SetSelected(k.Label)
	f.name.SetText(s.Name)
	f.target.SetText(s.Target)
	if s.Profile != "" {
		f.profile.SetSelected(s.Profile)
	}
	f.cred.SetText(s.Credential)
	var keys []string
	for k := range s.Options {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var lines []string
	for _, k := range keys {
		lines = append(lines, k+"="+s.Options[k])
	}
	f.options.SetText(strings.Join(lines, "\n"))
	f.insecure.SetChecked(s.Insecure)
	f.caFile.SetText(s.CAFile)
	f.enabled.SetChecked(s.IsEnabled())
}

// source legge e controlla il modulo; defName vale se il nome è vuoto.
func (f *sourceForm) source(defName string) (collector.Source, error) {
	k := f.info()
	if k.Kind == "" {
		return collector.Source{}, errors.New("scegli il tipo")
	}
	s := collector.Source{Name: strings.TrimSpace(f.name.Text), Kind: k.Kind, Target: strings.TrimSpace(f.target.Text),
		Credential: strings.TrimSpace(f.cred.Text), Insecure: f.insecure.Checked, CAFile: strings.TrimSpace(f.caFile.Text)}
	if s.Name == "" {
		s.Name = defName
	}
	if len(k.Profiles) > 0 {
		s.Profile = f.profile.Selected
	}
	if !f.enabled.Checked {
		off := false
		s.Enabled = &off
	}
	for i, l := range strings.Split(f.options.Text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		key, val, ok := strings.Cut(l, "=")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		if !ok || key == "" {
			return s, fmt.Errorf("opzioni, riga %d: serve chiave=valore", i+1)
		}
		if s.Options == nil {
			s.Options = map[string]string{}
		}
		if _, dup := s.Options[key]; dup {
			return s, fmt.Errorf("opzioni: %s ripetuta", key)
		}
		s.Options[key] = val
	}
	if s.Credential != "" && f.credKind != nil {
		ck, ok := f.credKind[s.Credential]
		switch {
		case !ok:
			return s, fmt.Errorf("credenziale %q inesistente nell'archivio", s.Credential)
		case k.CredKind != "" && ck != k.CredKind:
			return s, fmt.Errorf("la credenziale %q è di tipo %s, qui serve %s", s.Credential, ck, k.CredKind)
		}
	}
	if err := ops.ValidateSource(s); err != nil {
		return s, err
	}
	return s, nil
}

// credKinds elenca nome e tipo delle credenziali.
func credKinds(v *creds.Vault) map[string]string {
	out := map[string]string{}
	if v != nil {
		for n, e := range v.Entries {
			out[n] = e.Kind
		}
	}
	return out
}

// --- scansione ---

// withSources legge le sorgenti fuori dal thread dell'interfaccia.
func (a *App) withSources(done func(*backend.SourceInfo)) {
	a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		si, err := be.Sources(ctx)
		if err != nil {
			return nil, err
		}
		return func() { done(si) }, nil
	})
}

// scanDialog sceglie cosa scansionare: sorgenti della configurazione o una
// scansione puntuale.
func (a *App) scanDialog() {
	if a.be == nil {
		a.showInfo("Scansione", "Nessuna connessione: collegati prima a un database o a un server.")
		return
	}
	if !a.canWrite() {
		a.showError(backend.ErrReadOnly)
		return
	}
	a.withSources(func(si *backend.SourceInfo) {
		local := a.be.ConfigPath() != ""
		if local {
			// Con l'archivio già aperto le credenziali si propongono per nome.
			if a.vaultKey != nil || a.keyFileConfigured() {
				a.unlockVault(true, func(_ creds.Key, v *creds.Vault) { a.showScanDialog(si, credKinds(v)) })
				return
			}
		}
		a.showScanDialog(si, nil)
	})
}

func (a *App) keyFileConfigured() bool {
	_, kf, err := config.CredentialsFor(a.be.ConfigPath())
	return err == nil && kf != ""
}

// scanWindow tiene i campi del dialogo (per i test).
type scanWindow struct {
	m       *modal
	tabs    *container.AppTabs
	checks  map[string]*widget.Check
	form    *sourceForm
	save    *widget.Check
	msg     *widget.Label
	start   *widget.Button
	sources []collector.Source
}

func (a *App) showScanDialog(si *backend.SourceInfo, credKind map[string]string) *scanWindow {
	local := a.be.ConfigPath() != ""
	w := &scanWindow{checks: map[string]*widget.Check{}, sources: si.Sources}
	w.msg = widget.NewLabel("")
	w.msg.Importance = widget.DangerImportance
	w.msg.Wrapping = fyne.TextWrapWord

	// Sorgenti della configurazione.
	list := container.NewVBox()
	for _, s := range si.Sources {
		k, _ := ops.Kind(s.Kind)
		text := fmt.Sprintf("%s — %s — %s", s.Name, k.Label, s.Target)
		if s.Credential != "" {
			text += " (credenziale " + s.Credential + ")"
		}
		if !s.IsEnabled() {
			text += " — disattivata"
		}
		c := widget.NewCheck(text, nil)
		c.SetChecked(s.IsEnabled())
		w.checks[s.Name] = c
		list.Add(c)
	}
	setAll := func(on bool) {
		for _, s := range si.Sources {
			w.checks[s.Name].SetChecked(on && s.IsEnabled())
		}
	}
	top := []fyne.CanvasObject{
		widget.NewButtonWithIcon("Tutte le attive", theme.CheckButtonCheckedIcon(), func() { setAll(true) }),
		widget.NewButtonWithIcon("Nessuna", theme.CheckButtonIcon(), func() { setAll(false) }),
	}
	if local {
		top = append(top, widget.NewButtonWithIcon("Gestisci sorgenti…", theme.SettingsIcon(), func() { w.m.Hide(); a.sourcesDialog() }))
	}
	var configured fyne.CanvasObject
	if len(si.Sources) == 0 {
		where := "nella configurazione"
		if !local {
			where = "nella configurazione del server"
		}
		configured = container.NewVBox(widget.NewLabel("Nessuna sorgente "+where+"."),
			hint("Usa «Scansione puntuale» per una scansione al volo, o aggiungi sorgenti con Scansioni › Gestisci sorgenti."))
		if local {
			configured.(*fyne.Container).Add(widget.NewButtonWithIcon("Gestisci sorgenti…", theme.SettingsIcon(), func() { w.m.Hide(); a.sourcesDialog() }))
		}
	} else {
		configured = container.NewBorder(container.NewHBox(top...), nil, nil, nil, container.NewVScroll(list))
	}

	// Scansione puntuale.
	w.form = newSourceForm(credKind, false)
	w.form.name.SetPlaceHolder("facoltativo: serve per salvarla come sorgente")
	adhoc := container.NewVBox(w.form.box)
	if local {
		w.save = widget.NewCheck("Salva anche come sorgente nella configurazione", nil)
		adhoc.Add(w.save)
	} else {
		adhoc.Add(hint("La scansione gira sul server, con le sue credenziali (indicale per nome)."))
	}
	if !si.CredsAvailable {
		adhoc.Add(hint("Il server non può aprire le sue credenziali (credentials.key_file): funzionano solo i tipi che non ne usano."))
	}
	w.tabs = container.NewAppTabs(
		container.NewTabItemWithIcon("Sorgenti configurate", theme.ListIcon(), configured),
		container.NewTabItemWithIcon("Scansione puntuale", theme.SearchIcon(), container.NewVScroll(adhoc)),
	)
	if len(si.Sources) == 0 {
		w.tabs.SelectIndex(1)
	}
	w.start = widget.NewButtonWithIcon("Avvia scansione", theme.MediaPlayIcon(), func() { a.startScan(w) })
	w.start.Importance = widget.HighImportance
	cancel := widget.NewButton("Annulla", func() { w.m.Hide() })
	help := widget.NewButtonWithIcon("", theme.HelpIcon(), func() { a.ShowHelp("sorgenti") })
	w.m = a.newModal(nil, "Nuova scansione", container.NewBorder(nil,
		container.NewVBox(w.msg, container.NewHBox(help, layoutSpacer(), cancel, w.start)), nil, nil, w.tabs))
	w.m.Resize(fyne.NewSize(780, 620))
	w.m.Show()
	return w
}

// startScan controlla le scelte e avvia la scansione.
func (a *App) startScan(w *scanWindow) {
	w.msg.SetText("")
	local := a.be.ConfigPath() != ""
	job := backend.Job{Op: "scan"}
	var needCreds bool
	if w.tabs.SelectedIndex() == 0 {
		for _, s := range w.sources {
			if w.checks[s.Name].Checked {
				job.Sources = append(job.Sources, s.Name)
				needCreds = needCreds || s.Credential != ""
			}
		}
		if len(job.Sources) == 0 {
			w.msg.SetText("Scegli almeno una sorgente.")
			return
		}
	} else {
		def := "puntuale-" + w.form.info().Kind
		if w.save != nil && w.save.Checked && strings.TrimSpace(w.form.name.Text) == "" {
			w.msg.SetText("Per salvarla come sorgente serve un nome.")
			return
		}
		src, err := w.form.source(def)
		if err != nil {
			w.msg.SetText(err.Error())
			return
		}
		if w.save != nil && w.save.Checked {
			if err := config.SetSource(a.be.ConfigPath(), "", src); err != nil {
				w.msg.SetText(oneLine(err.Error()))
				return
			}
			a.updateMenu()
			job.Sources = []string{src.Name}
		} else {
			job.Adhoc = &src
		}
		needCreds = src.Credential != ""
	}
	if local && needCreds {
		a.unlockVault(false, func(k creds.Key, _ *creds.Vault) {
			job.Key = k
			w.m.Hide()
			a.runJob(job)
		})
		return
	}
	w.m.Hide()
	a.runJob(job)
}

// scanSources avvia subito la scansione delle sorgenti indicate ("all" = attive).
func (a *App) scanSources(names ...string) {
	if a.be == nil {
		return
	}
	a.withSources(func(si *backend.SourceInfo) {
		job := backend.Job{Op: "scan", Sources: names}
		chosen, err := ops.Select(&config.Config{Sources: si.Sources}, names...)
		if err != nil {
			a.showError(err)
			return
		}
		if a.be.ConfigPath() != "" && ops.NeedsVault(chosen) {
			a.unlockVault(false, func(k creds.Key, _ *creds.Vault) {
				job.Key = k
				a.runJob(job)
			})
			return
		}
		a.runJob(job)
	})
}

// --- gestione delle sorgenti ---

// sourcesWindow tiene i campi della finestra (per i test).
type sourcesWindow struct {
	m       *modal
	list    *widget.List
	sources []collector.Source
	sel     int
}

// sourcesDialog elenca e modifica le sorgenti della configurazione locale.
func (a *App) sourcesDialog() *sourcesWindow {
	if a.be == nil {
		return nil
	}
	cfgPath := a.be.ConfigPath()
	w := &sourcesWindow{sel: -1}
	reload := func() {
		c, err := config.Load(cfgPath)
		if err != nil {
			a.showError(err)
			return
		}
		w.sources = c.Sources
		w.sel = -1
		w.list.UnselectAll()
		w.list.Refresh()
	}
	w.list = widget.NewList(func() int { return len(w.sources) },
		func() fyne.CanvasObject {
			return container.NewVBox(widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), widget.NewLabel(""))
		},
		func(i widget.ListItemID, o fyne.CanvasObject) {
			s := w.sources[i]
			k, _ := ops.Kind(s.Kind)
			c := o.(*fyne.Container)
			title := s.Name + " — " + k.Label
			if !s.IsEnabled() {
				title += " (disattivata)"
			}
			c.Objects[0].(*widget.Label).SetText(title)
			sub := s.Target
			if s.Credential != "" {
				sub += " · credenziale " + s.Credential
			}
			if s.Profile != "" {
				sub += " · profilo " + s.Profile
			}
			c.Objects[1].(*widget.Label).SetText(sub)
		})
	w.list.OnSelected = func(i widget.ListItemID) { w.sel = i }
	if cfgPath == "" {
		// In remoto: solo elenco.
		a.withSources(func(si *backend.SourceInfo) {
			w.sources = si.Sources
			w.list.Refresh()
		})
		var m *modal
		closeB := widget.NewButton("Chiudi", func() { m.Hide() })
		m = a.newModal(nil, "Sorgenti del server", container.NewBorder(
			hint("Le sorgenti del server si cambiano nella sua configurazione (e si rendono attive riavviando netdesk serve)."),
			buttonsRow(closeB), nil, nil, w.list))
		m.Resize(fyne.NewSize(700, 480))
		m.Show()
		w.m = m
		return w
	}
	selected := func() (collector.Source, bool) {
		if w.sel < 0 || w.sel >= len(w.sources) {
			a.showInfo("Sorgenti", "Scegli prima una sorgente dall'elenco.")
			return collector.Source{}, false
		}
		return w.sources[w.sel], true
	}
	edit := func(old *collector.Source) {
		a.editSourceDialog(old, reload)
	}
	add := widget.NewButtonWithIcon("Nuova…", theme.ContentAddIcon(), func() { edit(nil) })
	mod := widget.NewButtonWithIcon("Modifica…", theme.DocumentCreateIcon(), func() {
		if s, ok := selected(); ok {
			edit(&s)
		}
	})
	toggle := widget.NewButtonWithIcon("Attiva/disattiva", theme.CheckButtonCheckedIcon(), func() {
		s, ok := selected()
		if !ok {
			return
		}
		on := !s.IsEnabled()
		if on {
			s.Enabled = nil
		} else {
			s.Enabled = &on
		}
		if err := config.SetSource(cfgPath, s.Name, s); err != nil {
			a.showError(err)
		}
		reload()
		a.updateMenu()
	})
	del := widget.NewButtonWithIcon("Elimina", theme.DeleteIcon(), func() {
		s, ok := selected()
		if !ok {
			return
		}
		a.showConfirm("Eliminare la sorgente?", fmt.Sprintf("%s viene tolta dalla configurazione. I dati già raccolti restano nel database.", s.Name), func(yes bool) {
			if !yes {
				return
			}
			if err := config.RemoveSource(cfgPath, s.Name); err != nil {
				a.showError(err)
			}
			reload()
			a.updateMenu()
		})
	})
	scan := widget.NewButtonWithIcon("Scansiona", theme.MediaPlayIcon(), func() {
		if s, ok := selected(); ok {
			a.scanSources(s.Name)
		}
	})
	scan.Importance = widget.HighImportance
	var m *modal
	closeB := widget.NewButton("Chiudi", func() { m.Hide() })
	m = a.newModal(nil, "Sorgenti", container.NewBorder(
		hint("Sorgenti in "+cfgPath+". Le modifiche si scrivono subito nel file (i commenti restano)."),
		container.NewHBox(add, mod, toggle, del, layoutSpacer(), scan, closeB), nil, nil, w.list))
	m.Resize(fyne.NewSize(760, 520))
	m.Show()
	w.m = m
	reload()
	return w
}

// editSourceDialog crea (old nil) o modifica una sorgente della configurazione.
func (a *App) editSourceDialog(old *collector.Source, saved func()) *sourceForm {
	var f *sourceForm
	open := func(credKind map[string]string) {
		f = newSourceForm(credKind, true)
		title := "Nuova sorgente"
		oldName := ""
		if old != nil {
			f.set(*old)
			title = "Sorgente " + old.Name
			oldName = old.Name
		}
		msg := widget.NewLabel("")
		msg.Importance = widget.DangerImportance
		msg.Wrapping = fyne.TextWrapWord
		var m *modal
		save := widget.NewButtonWithIcon("Salva", theme.DocumentSaveIcon(), func() {
			s, err := f.source("")
			if err != nil {
				msg.SetText(err.Error())
				return
			}
			if err := config.SetSource(a.be.ConfigPath(), oldName, s); err != nil {
				msg.SetText(oneLine(err.Error()))
				return
			}
			m.Hide()
			a.updateMenu()
			if saved != nil {
				saved()
			}
		})
		save.Importance = widget.HighImportance
		cancel := widget.NewButton("Annulla", func() { m.Hide() })
		m = a.newModal(nil, title, container.NewBorder(nil, container.NewVBox(msg, buttonsRow(cancel, save)), nil, nil,
			container.NewVScroll(f.box)))
		m.Resize(fyne.NewSize(720, 600))
		m.Show()
	}
	if a.vaultKey != nil || a.keyFileConfigured() {
		a.unlockVault(true, func(_ creds.Key, v *creds.Vault) { open(credKinds(v)) })
	} else {
		open(nil)
	}
	return f
}
