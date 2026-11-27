package gui

// Menu principale: tutte le funzioni di NetDesk raggiungibili dalla GUI.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"fmt"

	"fyne.io/fyne/v2"

	"netdesk/internal/backend"
	"netdesk/internal/collector"
	"netdesk/internal/ops"
	"netdesk/internal/store"
	"netdesk/internal/version"
)

// appMenu tiene le voci da attivare o disattivare secondo la connessione.
type appMenu struct {
	main *fyne.MainMenu
	// voci che servono una connessione
	connected []*fyne.MenuItem
	// voci che scrivono (sola lettura = spente)
	write []*fyne.MenuItem
	// voci solo per la modalità locale (configurazione e credenziali qui)
	local []*fyne.MenuItem
	// sottomenu con le sorgenti da scansionare
	sources *fyne.MenuItem
	// sottomenu del sistema grafico (solo Linux e BSD)
	platform *fyne.MenuItem
	items    map[string]*fyne.MenuItem // per titolo (test)
}

func (a *App) buildMenu() {
	m := &appMenu{items: map[string]*fyne.MenuItem{}}
	item := func(label string, f func(), groups ...*[]*fyne.MenuItem) *fyne.MenuItem {
		it := fyne.NewMenuItem(label, f)
		for _, g := range groups {
			*g = append(*g, it)
		}
		m.items[label] = it
		return it
	}
	sep := fyne.NewMenuItemSeparator

	file := fyne.NewMenu("File",
		item("Connessione…", a.connectDialog),
		item("Nuovo database…", a.NewDatabaseWizard),
		sep(),
		item("Stato del database…", a.dbStatusDialog, &m.connected),
		item("Password del database…", func() { a.dbPasswordDialog() }, &m.connected, &m.local),
		sep(),
		item("Copia la riga selezionata", a.copyRow, &m.connected),
		item("Esporta la tabella in CSV…", a.exportCSV, &m.connected),
	)

	var viewItems []*fyne.MenuItem
	for _, v := range a.views {
		v := v
		viewItems = append(viewItems, item(v.title, func() { a.show(v) }, &m.connected))
	}
	viewItems = append(viewItems, sep(), item("Aggiorna (F5)", a.RefreshCurrent, &m.connected))
	if unixDesktop() {
		m.platform = fyne.NewMenuItem("Sistema grafico", nil)
		m.platform.ChildMenu = fyne.NewMenu("")
		for _, c := range []struct{ label, value string }{
			{"Automatico", PlatformAuto},
			{"Wayland nativo", PlatformWayland},
			{"X11 (anche XWayland)", PlatformX11},
		} {
			c := c
			it := fyne.NewMenuItem(c.label, func() { a.setPlatform(c.value) })
			m.items["Sistema grafico: "+c.label] = it
			m.platform.ChildMenu.Items = append(m.platform.ChildMenu.Items, it)
		}
		viewItems = append(viewItems, sep(), m.platform)
	}
	view := fyne.NewMenu("Visualizza", viewItems...)

	m.sources = item("Scansiona una sorgente", nil, &m.connected, &m.write)
	m.sources.ChildMenu = fyne.NewMenu("")
	scans := fyne.NewMenu("Scansioni",
		item("Nuova scansione…", a.scanDialog, &m.connected, &m.write),
		item("Scansiona tutte le sorgenti attive", func() { a.scanSources("all") }, &m.connected, &m.write),
		m.sources,
		item("Gestisci sorgenti…", func() { a.sourcesDialog() }, &m.connected),
		sep(),
		item("Riconcilia", func() { a.runJob(backend.Job{Op: "reconcile"}) }, &m.connected, &m.write),
		item("Applica la retention", func() { a.runJob(backend.Job{Op: "prune"}) }, &m.connected, &m.write),
		item("Importa le reti dalla configurazione", func() { a.runJob(backend.Job{Op: "networks-sync"}) }, &m.connected, &m.write),
		item("Scansioni eseguite", func() { a.showTab("Scansioni") }, &m.connected),
	)

	// Le credenziali stanno in Gestione: un menu in meno fa entrare la barra
	// anche in una colonna stretta di un compositor a tiling.
	inv := fyne.NewMenu("Gestione",
		item("Nuova rete…", func() { a.networkDialog(nil) }, &m.connected, &m.write),
		item("Incongruenze", func() { a.showTab("Incongruenze") }, &m.connected),
		item("Registro delle azioni", func() { a.showTab("Registro") }, &m.connected),
		sep(),
		item("Gestisci le credenziali…", a.credsDialog, &m.connected, &m.local),
		item("Crea un file di chiave…", a.keygenDialog, &m.connected, &m.local),
		item("Blocca le credenziali (dimentica la passphrase)", func() {
			a.vaultKey = nil
			a.setStatus("credenziali bloccate")
		}, &m.connected, &m.local),
	)

	vulns := fyne.NewMenu("Vulnerabilità",
		item("Aggiorna il database delle vulnerabilità", func() { a.runJob(backend.Job{Op: "vulns-update"}) }, &m.connected, &m.write),
		item("Controlla i pacchetti degli asset", func() { a.runJob(backend.Job{Op: "vulns-check"}) }, &m.connected, &m.write),
		item("Stato del database delle vulnerabilità…", a.vulnStatusDialog, &m.connected),
		item("Controllo di NetDesk stesso…", a.selfCheckDialog, &m.connected),
	)

	help := fyne.NewMenu("Aiuto",
		item("Guida (F1)", func() { a.ShowHelp("") }),
		item("Sorgenti e scansioni", func() { a.ShowHelp("sorgenti") }),
		item("Credenziali", func() { a.ShowHelp("credenziali") }),
		item("Interfaccia grafica", func() { a.ShowHelp("gui") }),
		sep(),
		item("Informazioni su "+version.Name, a.about),
	)
	m.main = fyne.NewMainMenu(file, view, scans, inv, vulns, help)
	a.menu = m
	a.W.SetMainMenu(m.main)
	a.updateMenu()
}

// updateMenu accende e spegne le voci secondo la connessione e rilegge le
// sorgenti per il sottomenu.
func (a *App) updateMenu() {
	m := a.menu
	if m == nil {
		return
	}
	connected := a.be != nil
	write := connected && a.be.CanWrite()
	local := connected && a.be.ConfigPath() != ""
	for _, it := range m.connected {
		it.Disabled = !connected
	}
	for _, it := range m.write {
		it.Disabled = it.Disabled || !write
	}
	for _, it := range m.local {
		it.Disabled = it.Disabled || !local
	}
	if m.platform != nil {
		cur := a.FA.Preferences().String(prefPlatform)
		vals := []string{PlatformAuto, PlatformWayland, PlatformX11}
		for i, it := range m.platform.ChildMenu.Items {
			it.Checked = vals[i] == cur
		}
	}
	m.main.Refresh()
	if !connected {
		return
	}
	a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		si, err := be.Sources(ctx)
		if err != nil {
			// Il menu resta senza elenco; l'errore si vede aprendo la scansione.
			return func() { a.setSourcesMenu(nil) }, nil
		}
		return func() { a.setSourcesMenu(si.Sources) }, nil
	})
}

func (a *App) setSourcesMenu(sources []collector.Source) {
	m := a.menu
	var items []*fyne.MenuItem
	for _, s := range sources {
		s := s
		k, _ := ops.Kind(s.Kind)
		label := s.Name + " (" + k.Label + ")"
		if !s.IsEnabled() {
			label += " — disattivata"
		}
		items = append(items, fyne.NewMenuItem(label, func() { a.scanSources(s.Name) }))
	}
	if len(items) == 0 {
		none := fyne.NewMenuItem("Nessuna sorgente configurata", nil)
		none.Disabled = true
		items = append(items, none)
	}
	m.sources.ChildMenu.Items = items
	m.main.Refresh()
}

// dbStatusDialog mostra database, schema e contenuto (come netdesk db status).
func (a *App) dbStatusDialog() {
	a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		s, err := be.Summary(ctx)
		if err != nil {
			return nil, err
		}
		text := "Connessione: " + be.Describe() + "\n"
		if l, ok := be.(*backend.Local); ok {
			v, err := l.Store.SchemaVersion()
			if err == nil {
				text += fmt.Sprintf("Schema: versione %d (ultima %d)\n", v, store.LatestSchema())
			}
			assets, ips, scans, err := l.Store.Counts(ctx)
			if err == nil {
				text += fmt.Sprintf("Contenuto: %d asset, %d indirizzi, %d scansioni\n", assets, ips, scans)
			}
			text += "Configurazione: " + l.ConfigPath() + "\n"
		}
		total, open := 0, 0
		for _, n := range s.AssetsByStatus {
			total += n
		}
		for _, n := range s.FindingsBySev {
			open += n
		}
		text += fmt.Sprintf("Asset: %d · indirizzi: %d · reti: %d · incongruenze aperte: %d", total, s.IPs, s.Networks, open)
		if !be.CanWrite() {
			text += "\nIl server è in sola lettura (api.write: false)."
		}
		return func() { a.messageModal(nil, "Stato del database", text, nil) }, nil
	})
}

// setPlatform salva la scelta del sistema grafico: vale dal prossimo avvio
// (GLFW si sceglie una volta sola).
func (a *App) setPlatform(v string) {
	a.FA.Preferences().SetString(prefPlatform, v)
	a.updateMenu()
	what := map[string]string{PlatformAuto: "automatico (Wayland nativo sui compositor a tiling, altrimenti decide il sistema)",
		PlatformWayland: "Wayland nativo", PlatformX11: "X11 (su Wayland tramite XWayland)"}[v]
	msg := "Sistema grafico: " + what + ".\nVale dal prossimo avvio di NetDesk."
	if userFynePlatform != "" {
		msg += "\nLa variabile FYNE_PLATFORM=" + userFynePlatform + " ha comunque la precedenza."
	}
	a.showInfo("Sistema grafico", msg)
}
