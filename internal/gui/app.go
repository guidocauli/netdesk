// Package gui è l'interfaccia grafica nativa di NetDesk (Fyne), che non
// richiede un browser: legge il database in locale o un server netdesk
// serve in remoto.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package gui

import (
	"context"
	_ "embed"
	"fmt"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/creds"
	"netdesk/internal/version"
)

//go:embed icon.png
var iconPNG []byte

// Icon è l'icona dell'applicazione.
var Icon = fyne.NewStaticResource("netdesk.png", iconPNG)

// loadTimeout limita una singola lettura (la mappa più grande sta ben sotto).
const loadTimeout = 2 * time.Minute

// view è una scheda della finestra principale.
type view struct {
	title string
	icon  fyne.Resource
	obj   fyne.CanvasObject
	// load legge i dati fuori dal thread dell'interfaccia e restituisce la
	// funzione che li applica ai widget (eseguita sul thread dell'interfaccia).
	load  func(ctx context.Context, be backend.Backend) (apply func(), err error)
	table *DataTable // per copia ed esportazione; nil se la scheda non ne ha
	name  string     // nome del file CSV esportato
	stale bool
	item  *container.TabItem
}

// App è la finestra principale.
type App struct {
	FA fyne.App
	W  fyne.Window

	be  backend.Backend
	gen int // cresce a ogni connessione: i risultati vecchi vengono scartati

	tabs    *container.AppTabs
	views   []*view
	status  *widget.Label
	busy    *widget.ProgressBarInfinite
	pending int

	inventory *inventoryView
	findings  *findingsView
	vulns     *vulnsView
	mapv      *mapTab
	networks  *networksView
	ipNetwork *widget.Entry // filtro di rete della scheda Indirizzi
	ipsView   *view

	assetWins  map[string]fyne.Window
	lastAction string // esito dell'ultima azione di gestione, resta nella barra
	help       *helpWindow
	conn       ConnectParams // connessione in uso (per il cambio password)
	job        *jobWindow    // ultima operazione lunga avviata
	menu       *appMenu
	// Platform è la scelta del sistema grafico fatta all'avvio (ChoosePlatform).
	Platform string
	vaultKey *creds.Key // chiave delle credenziali aperte (fino alla prossima connessione)

	// Sync esegue i caricamenti sul thread chiamante (per i test).
	Sync bool
}

// NewApp costruisce la finestra principale, ancora senza connessione.
func NewApp(fa fyne.App) *App {
	a := &App{FA: fa, assetWins: map[string]fyne.Window{}}
	fa.Settings().SetTheme(Theme())
	a.W = fa.NewWindow(version.Name)
	a.W.SetIcon(Icon)
	a.status = widget.NewLabel("Non connesso")
	a.status.Truncation = fyne.TextTruncateEllipsis
	a.busy = widget.NewProgressBarInfinite()
	a.busy.Hide()

	a.inventory = newInventoryView(a)
	a.findings = newFindingsView(a)
	a.vulns = newVulnsView(a)
	a.mapv = newMapTab(a)
	a.networks = newNetworksView(a)
	a.ipsView = newIPsView(a)
	a.views = []*view{
		newSummaryView(a),
		a.mapv.view,
		a.inventory.view,
		a.ipsView,
		a.networks.view,
		newVLANView(a),
		newVXLANView(a),
		a.findings.view,
		a.vulns.view,
		newLinksView(a),
		newScansView(a),
		newActionsView(a),
	}
	var items []*container.TabItem
	for _, v := range a.views {
		v.item = container.NewTabItemWithIcon(v.title, v.icon, v.obj)
		v.stale = true
		items = append(items, v.item)
	}
	a.tabs = container.NewAppTabs(items...)
	a.tabs.OnSelected = func(*container.TabItem) {
		if v := a.current(); v != nil && v.stale {
			a.refresh(v)
		}
	}

	tb := widget.NewToolbar(
		widget.NewToolbarAction(theme.ViewRefreshIcon(), func() { a.RefreshCurrent() }),
		widget.NewToolbarAction(theme.ContentCopyIcon(), a.copyRow),
		widget.NewToolbarAction(theme.DocumentSaveIcon(), a.exportCSV),
		widget.NewToolbarSeparator(),
		widget.NewToolbarAction(theme.MediaPlayIcon(), a.scanDialog),
		widget.NewToolbarSeparator(),
		widget.NewToolbarAction(theme.ComputerIcon(), a.connectDialog),
		widget.NewToolbarAction(theme.AccountIcon(), func() { a.dbPasswordDialog() }),
		widget.NewToolbarSpacer(),
		widget.NewToolbarAction(theme.HelpIcon(), func() { a.ShowHelp("") }),
		widget.NewToolbarAction(theme.InfoIcon(), a.about),
	)
	bottom := container.NewBorder(nil, nil, nil, container.NewGridWrap(fyne.NewSize(120, 8), a.busy), a.status)
	a.W.SetContent(shrinkable(container.NewBorder(tb, bottom, nil, nil, a.tabs), mainMinCap))
	a.W.Resize(startSize(fa.Preferences()))

	a.W.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyF5}, func(fyne.Shortcut) { a.RefreshCurrent() })
	a.W.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyF1}, func(fyne.Shortcut) { a.ShowHelp("") })
	a.W.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyR, Modifier: fyne.KeyModifierShortcutDefault},
		func(fyne.Shortcut) { a.RefreshCurrent() })
	a.W.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyF, Modifier: fyne.KeyModifierShortcutDefault},
		func(fyne.Shortcut) { a.focusFilter() })
	a.W.SetCloseIntercept(func() {
		rememberSize(a.FA.Preferences(), a.W)
		a.W.Close()
	})
	a.W.SetOnClosed(func() {
		if a.be != nil {
			a.be.Close()
		}
	})
	a.W.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyN, Modifier: fyne.KeyModifierShortcutDefault},
		func(fyne.Shortcut) {
			if !blocked(a.W) {
				a.scanDialog()
			}
		})
	a.buildMenu()
	a.W.SetMaster()
	return a
}

// statusBase è la parte fissa della barra di stato.
func (a *App) statusBase() string {
	if a.be == nil {
		return "Non connesso"
	}
	s := a.be.Describe()
	if !a.be.CanWrite() {
		s += " · sola lettura"
	}
	return s
}

// setStatus mostra msg dopo la base e l'ultima azione di gestione.
func (a *App) setStatus(msg string) {
	s := a.statusBase()
	if a.lastAction != "" {
		s += " · " + a.lastAction
	}
	if msg != "" {
		s += " · " + msg
	}
	a.status.SetText(s)
}

// Backend restituisce la connessione corrente (nil se assente).
func (a *App) Backend() backend.Backend { return a.be }

// Connect sostituisce la connessione e ricarica la scheda visibile.
func (a *App) Connect(be backend.Backend) {
	if a.be != nil && a.be != be {
		a.be.Close()
	}
	a.be = be
	a.gen++
	for id, w := range a.assetWins {
		w.Close()
		delete(a.assetWins, id)
	}
	for _, v := range a.views {
		v.stale = true
	}
	a.W.SetTitle(version.Name + " — " + be.Describe())
	a.lastAction = ""
	a.vaultKey = nil
	a.status.SetText(a.statusBase())
	a.updateMenu()
	a.RefreshCurrent()
}

func (a *App) current() *view {
	sel := a.tabs.Selected()
	for _, v := range a.views {
		if v.item == sel {
			return v
		}
	}
	return nil
}

// RefreshCurrent ricarica la scheda visibile e segna le altre da ricaricare.
func (a *App) RefreshCurrent() {
	for _, v := range a.views {
		v.stale = true
	}
	if v := a.current(); v != nil {
		a.refresh(v)
	}
}

// Show porta in primo piano la scheda v e la ricarica se serve.
func (a *App) show(v *view) {
	if a.tabs.Selected() != v.item {
		v.stale = true
		a.tabs.Select(v.item) // OnSelected ricarica
		return
	}
	a.refresh(v)
}

// showIPsIn apre gli indirizzi filtrati su una rete.
func (a *App) showIPsIn(cidr string) {
	a.ipNetwork.SetText(cidr)
	a.show(a.ipsView)
}

// showTab porta in primo piano la scheda con quel titolo.
func (a *App) showTab(title string) {
	for _, v := range a.views {
		if v.title == title {
			a.show(v)
			return
		}
	}
}

// refresh carica i dati di una scheda senza bloccare l'interfaccia.
func (a *App) refresh(v *view) {
	if a.be == nil {
		return
	}
	v.stale = false
	be, gen := a.be, a.gen
	a.setBusy(+1)
	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
		defer cancel()
		apply, err := v.load(ctx, be)
		a.ui(func() {
			a.setBusy(-1)
			if gen != a.gen {
				return // connessione cambiata nel frattempo
			}
			if err != nil {
				v.stale = true
				a.setStatus("errore: " + oneLine(err.Error()))
				a.showError(err)
				return
			}
			if apply != nil {
				apply()
			}
			a.setStatus(fmt.Sprintf("%s aggiornato alle %s", v.title, time.Now().Format("15:04:05")))
		})
	}
	if a.Sync {
		run()
		return
	}
	go run()
}

// load esegue un caricamento fuori dalla scheda (finestre degli asset, pannelli).
func (a *App) load(f func(ctx context.Context, be backend.Backend) (func(), error)) {
	if a.be == nil {
		return
	}
	be, gen := a.be, a.gen
	a.setBusy(+1)
	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), loadTimeout)
		defer cancel()
		apply, err := f(ctx, be)
		a.ui(func() {
			a.setBusy(-1)
			if gen != a.gen {
				return
			}
			if err != nil {
				a.showError(err)
				return
			}
			if apply != nil {
				apply()
			}
		})
	}
	if a.Sync {
		run()
		return
	}
	go run()
}

// ui esegue f sul thread dell'interfaccia.
func (a *App) ui(f func()) {
	if a.Sync {
		f()
		return
	}
	fyne.Do(f)
}

func (a *App) setBusy(d int) {
	a.pending += d
	if a.pending < 0 {
		a.pending = 0
	}
	if a.pending > 0 {
		a.busy.Show()
		a.busy.Start()
	} else {
		a.busy.Stop()
		a.busy.Hide()
	}
}

// LastError è l'ultimo errore mostrato (per i test).
var LastError error

func (a *App) showError(err error) {
	a.showErrorIn(nil, err)
}

func (a *App) focusFilter() {
	if v := a.current(); v != nil && v.table != nil {
		a.W.Canvas().Focus(v.table.Filter)
	}
}

func (a *App) copyRow() {
	v := a.current()
	if v == nil || v.table == nil {
		return
	}
	i := v.table.Selected()
	if i < 0 {
		a.setStatus("Scegliere prima una riga da copiare")
		return
	}
	a.FA.Clipboard().SetContent(v.table.RowTSV(i))
	a.setStatus("Riga copiata negli appunti")
}

func (a *App) exportCSV() {
	v := a.current()
	if v == nil || v.table == nil {
		a.setStatus("Questa scheda non ha una tabella da esportare")
		return
	}
	a.fileSave(nil, fmt.Sprintf("netdesk-%s-%s.csv", v.name, time.Now().Format("20060102-1504")), func(w fyne.URIWriteCloser, err error) {
		if err != nil {
			a.showError(err)
			return
		}
		if w == nil {
			return
		}
		werr := v.table.WriteCSV(w)
		cerr := w.Close()
		if werr == nil {
			werr = cerr
		}
		if werr != nil {
			a.showError(werr)
			return
		}
		a.setStatus("Esportato " + w.URI().Path())
	})
}

func (a *App) about() {
	msg := fmt.Sprintf("%s %s\n%s\n\nMappatura e inventario della rete.\nGuida in linea: F1.\n\nReport bugs to: %s",
		version.Name, version.Version, version.Author, version.Author)
	if ds := DisplayServer(); ds != "" {
		msg += "\n\nSistema grafico: " + ds
		if a.Platform != "" {
			msg += " — scelta: " + a.Platform
		}
		if wm := TilingWM(); wm != "" {
			msg += "\nGestore di finestre a tiling: " + wm
		}
	}
	if a.be != nil {
		msg += "\n\nConnessione: " + a.be.Describe()
	}
	a.showInfo("Informazioni su "+version.Name, msg)
}
