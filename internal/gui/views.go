package gui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
	"netdesk/internal/store"
)

// ---------- Riepilogo ----------

func newSummaryView(a *App) *view {
	body := container.NewVBox(widget.NewLabel("Nessun dato"))
	v := &view{title: "Riepilogo", icon: theme.HomeIcon(), obj: container.NewVScroll(body)}
	v.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		s, err := be.Summary(ctx)
		if err != nil {
			return nil, err
		}
		return func() { body.Objects = summaryContent(a, s); body.Refresh() }, nil
	}
	return v
}

func summaryContent(a *App, s *store.Summary) []fyne.CanvasObject {
	// Ogni casella porta alla scheda con il dettaglio (un pulsante disattivato
	// sarebbe sbiadito e poco leggibile).
	card := func(n int, title string, tap func()) fyne.CanvasObject {
		return widget.NewButton(fmt.Sprintf("%d\n%s", n, title), tap)
	}
	goTo := func(title string) func() { return func() { a.showTab(title) } }
	grid := func(objs ...fyne.CanvasObject) *fyne.Container {
		return container.NewGridWrap(fyne.NewSize(170, 64), objs...)
	}
	var kinds []fyne.CanvasObject
	for _, k := range kindOrder[1:] {
		if n := s.AssetsByKind[k]; n > 0 {
			k := k
			kinds = append(kinds, card(n, label(kindLabels, k), func() { a.inventory.showFiltered(k, "") }))
		}
	}
	var stats []fyne.CanvasObject
	for _, k := range statusOrder[1:] {
		if n := s.AssetsByStatus[k]; n > 0 {
			k := k
			stats = append(stats, card(n, label(statusLabels, k), func() { a.inventory.showFiltered("", k) }))
		}
	}
	var rules []fyne.CanvasObject
	names := make([]string, 0, len(s.FindingsByRule))
	for r := range s.FindingsByRule {
		names = append(names, r)
	}
	sort.Strings(names)
	for _, r := range names {
		r := r
		if r == store.RuleVulnerable {
			continue // hanno la loro casella
		}
		rules = append(rules, card(s.FindingsByRule[r], r, func() { a.findings.showRule(r) }))
	}
	if len(rules) == 0 {
		rules = append(rules, widget.NewLabel("Nessuna incongruenza aperta"))
	}
	net := grid(
		card(s.Networks, "reti", goTo("Reti")),
		card(s.IPs, "indirizzi IP", goTo("Indirizzi")),
		card(s.VLANs, "VLAN", goTo("VLAN")),
		card(s.VNIs, "VNI VXLAN", goTo("VXLAN")),
		card(s.LinksByMethod["lldp"]+s.LinksByMethod["cdp"], "collegamenti LLDP/CDP", goTo("Collegamenti")),
		card(s.LinksByMethod["fdb"], "da tabella MAC", goTo("Collegamenti")),
	)
	scans := widget.NewLabel("Nessuna scansione")
	if len(s.LastScans) > 0 {
		var lines []string
		for _, sc := range s.LastScans {
			lines = append(lines, fmt.Sprintf("%s  %s %s  %s  %s", fmtTime(sc.StartedAt), sc.Collector, oneLine(sc.Target), sc.Status, statsText(sc.Stats)))
		}
		scans.SetText(strings.Join(lines, "\n"))
	}
	scans.Wrapping = fyne.TextWrapWord
	if len(kinds) == 0 && len(s.LastScans) == 0 {
		// Database appena creato: si dice cosa fare.
		l := widget.NewLabel("Il database è vuoto. Per riempirlo: Scansioni › Nuova scansione… (Ctrl+N) scansiona subito una rete, " +
			"un server, uno switch o un hypervisor; Scansioni › Gestisci sorgenti… e Gestione › Gestisci le credenziali… " +
			"preparano le scansioni da ripetere. La guida (F1) spiega i passi in \"Avvio rapido\".")
		l.Wrapping = fyne.TextWrapWord
		scan := widget.NewButtonWithIcon("Nuova scansione…", theme.MediaPlayIcon(), a.scanDialog)
		scan.Importance = widget.HighImportance
		guide := widget.NewButtonWithIcon("Avvio rapido", theme.HelpIcon(), func() { a.ShowHelp("avvio-rapido") })
		return []fyne.CanvasObject{widget.NewCard("Database vuoto", "", container.NewVBox(l, container.NewHBox(scan, guide)))}
	}
	return []fyne.CanvasObject{
		widget.NewCard("Asset per tipo", "", grid(kinds...)),
		widget.NewCard("Asset per stato", "", grid(stats...)),
		widget.NewCard("Incongruenze aperte", fmt.Sprintf("critiche %d · avvisi %d · info %d",
			s.FindingsBySev["critical"], s.FindingsBySev["warning"], s.FindingsBySev["info"]), grid(rules...)),
		vulnCard(a, s, card, grid),
		widget.NewCard("Rete", "", net),
		widget.NewCard("Ultime scansioni", "", scans),
	}
}

// ---------- Inventario ----------

type inventoryView struct {
	*view
	a      *App
	rows   []store.AssetRow
	kind   *widget.Select
	status *widget.Select
	query  *widget.Entry
	detail *fyne.Container
	shown  string // ID dell'asset nel pannello
}

func newInventoryView(a *App) *inventoryView {
	iv := &inventoryView{a: a}
	t := NewDataTable([]Column{
		{Title: "Nome", Width: 220, Get: func(i int) string { return iv.rows[i].Name }},
		{Title: "Tipo", Width: 130, Get: func(i int) string { return label(kindLabels, iv.rows[i].Kind) }},
		{Title: "Stato", Width: 110, Get: func(i int) string { return label(statusLabels, iv.rows[i].Status) }},
		{Title: "SO", Width: 160, Get: func(i int) string { return iv.rows[i].OS }},
		{Title: "IP", Width: 200, Get: func(i int) string { return strings.Join(iv.rows[i].IPs, ", ") },
			Key: func(i int) string { return first(iv.rows[i].IPs) }},
		{Title: "Incongruenze", Width: 100, Get: func(i int) string { return itoa0(iv.rows[i].Findings) }},
		{Title: "Vulnerabilità", Width: 100, Get: func(i int) string {
			r := iv.rows[i]
			if r.VulnsCritical > 0 {
				return fmt.Sprintf("%d (%d crit.)", r.Vulns, r.VulnsCritical)
			}
			return itoa0(r.Vulns)
		}, Key: func(i int) string {
			return fmt.Sprintf("%06d%06d", 999999-iv.rows[i].VulnsCritical, 999999-iv.rows[i].Vulns)
		}},
		{Title: "Ultimo visto", Width: 140, Get: func(i int) string { return fmtTime(iv.rows[i].LastSeen) },
			Key: func(i int) string { return sortKeyTime(iv.rows[i].LastSeen) }},
	})
	iv.detail = container.NewStack(widget.NewLabel("Scegliere un asset"))
	t.OnActivate = func(i int) { iv.showDetail(iv.rows[i].ID) }
	iv.kind = widget.NewSelect(optionLabels(kindOrder, kindLabels, "Tutti i tipi"), func(string) { iv.reload() })
	iv.kind.SetSelectedIndex(0)
	iv.status = widget.NewSelect(optionLabels(statusOrder, statusLabels, "Tutti gli stati"), func(string) { iv.reload() })
	iv.status.SetSelectedIndex(0)
	iv.query = widget.NewEntry()
	iv.query.SetPlaceHolder("Nome o indirizzo (sul server)")
	iv.query.OnSubmitted = func(string) { iv.reload() }
	// Due righe: i filtri entrano anche in una colonna stretta.
	filters := container.NewVBox(container.NewGridWithColumns(2, iv.kind, iv.status),
		container.NewBorder(nil, nil, nil, widget.NewButtonWithIcon("", theme.SearchIcon(), iv.reload), iv.query))
	split := container.NewHSplit(container.NewBorder(filters, nil, nil, nil, t.Widget()), iv.detail)
	split.Offset = 0.62
	iv.view = &view{title: "Inventario", icon: theme.ListIcon(), obj: split, table: t, name: "inventario"}
	iv.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		f := store.AssetFilter{
			Kind:   keyFor(kindOrder, kindLabels, "Tutti i tipi", iv.kind.Selected),
			Status: keyFor(statusOrder, statusLabels, "Tutti gli stati", iv.status.Selected),
			Query:  strings.TrimSpace(iv.query.Text),
		}
		rows, err := be.ListAssets(ctx, f)
		if err != nil {
			return nil, err
		}
		return func() { iv.rows = rows; t.SetLen(len(rows)) }, nil
	}
	return iv
}

func (iv *inventoryView) reload() {
	if iv.view != nil && iv.a.be != nil {
		iv.a.refresh(iv.view)
	}
}

// showFiltered apre l'inventario con un tipo o uno stato.
func (iv *inventoryView) showFiltered(kind, status string) {
	// I callback dei Select ricaricherebbero due volte: li si imposta senza.
	kf, sf := iv.kind.OnChanged, iv.status.OnChanged
	iv.kind.OnChanged, iv.status.OnChanged = nil, nil
	iv.kind.SetSelected(optionLabels([]string{kind}, kindLabels, "Tutti i tipi")[0])
	iv.status.SetSelected(optionLabels([]string{status}, statusLabels, "Tutti gli stati")[0])
	iv.kind.OnChanged, iv.status.OnChanged = kf, sf
	iv.query.SetText("")
	iv.table.Filter.SetText("")
	iv.a.show(iv.view)
}

func (iv *inventoryView) showDetail(id string) {
	iv.shown = id
	iv.a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		d, err := be.GetAsset(ctx, id)
		if errors.Is(err, backend.ErrNotFound) {
			// Sparito (unito a un altro o ritirato e rimosso): pannello vuoto, niente errore.
			return func() {
				if iv.shown == id {
					iv.shown = ""
					iv.detail.Objects = []fyne.CanvasObject{widget.NewLabel("L'asset non esiste più (unito a un altro?)")}
					iv.detail.Refresh()
				}
			}, nil
		}
		if err != nil {
			return nil, err
		}
		return func() {
			if iv.shown != id {
				return // nel frattempo è stato scelto un altro asset
			}
			iv.detail.Objects = []fyne.CanvasObject{assetDetailContent(iv.a, d, true)}
			iv.detail.Refresh()
		}, nil
	})
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

// ---------- Indirizzi ----------

func newIPsView(a *App) *view {
	var rows []store.IPRow
	t := NewDataTable([]Column{
		{Title: "Indirizzo", Width: 200, Get: func(i int) string { return rows[i].Address }},
		{Title: "Prefisso", Width: 70, Get: func(i int) string { return itoa0(rows[i].PrefixLen) }},
		{Title: "Famiglia", Width: 70, Get: func(i int) string { return "IPv" + strconv.Itoa(int(rows[i].Family)) }},
		{Title: "Ambito", Width: 90, Get: func(i int) string { return rows[i].Scope }},
		{Title: "Asset", Width: 200, Get: func(i int) string { return rows[i].AssetName }},
		{Title: "Tipo", Width: 120, Get: func(i int) string { return label(kindLabels, rows[i].AssetKind) }},
		{Title: "Interfaccia", Width: 110, Get: func(i int) string { return rows[i].Interface }},
		{Title: "MAC", Width: 140, Get: func(i int) string { return rows[i].MAC }},
		{Title: "Primario", Width: 70, Get: func(i int) string { return yes(rows[i].IsPrimary) }},
		{Title: "Fonte", Width: 90, Get: func(i int) string { return rows[i].Source }},
		{Title: "Ultimo visto", Width: 140, Get: func(i int) string { return fmtTime(rows[i].LastSeen) },
			Key: func(i int) string { return sortKeyTime(rows[i].LastSeen) }},
	})
	t.OnActivate = func(i int) { a.openAsset(rows[i].AssetID) }
	family := widget.NewSelect([]string{"IPv4 e IPv6", "IPv4", "IPv6"}, nil)
	family.SetSelectedIndex(0)
	network := widget.NewEntry()
	network.SetPlaceHolder("Rete CIDR, es. 10.10.0.0/16")
	a.ipNetwork = network
	vlan := widget.NewEntry()
	vlan.SetPlaceHolder("VLAN")
	kind := widget.NewSelect(optionLabels(kindOrder, kindLabels, "Tutti i tipi"), nil)
	kind.SetSelectedIndex(0)
	ll := widget.NewCheck("link-local", nil)
	v := &view{title: "Indirizzi", icon: theme.StorageIcon(), table: t, name: "indirizzi"}
	apply := widget.NewButtonWithIcon("Applica", theme.SearchIcon(), func() { a.refresh(v) })
	network.OnSubmitted = func(string) { a.refresh(v) }
	vlan.OnSubmitted = func(string) { a.refresh(v) }
	family.OnChanged = func(string) { a.refresh(v) }
	kind.OnChanged = func(string) { a.refresh(v) }
	ll.OnChanged = func(bool) { a.refresh(v) }
	vlanBox := container.NewGridWrap(fyne.NewSize(90, vlan.MinSize().Height), vlan)
	filters := container.NewBorder(nil, nil, container.NewHBox(family, kind), container.NewHBox(vlanBox, ll, apply), network)
	v.obj = container.NewBorder(filters, nil, nil, nil, t.Widget())
	v.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		f := model.IPFilter{
			Network:          strings.TrimSpace(network.Text),
			IncludeLinkLocal: ll.Checked,
			AssetKind:        model.AssetKind(keyFor(kindOrder, kindLabels, "Tutti i tipi", kind.Selected)),
		}
		switch family.Selected {
		case "IPv4":
			f.Family = ipaddr.V4
		case "IPv6":
			f.Family = ipaddr.V6
		}
		if f.Network != "" {
			if _, _, err := ipaddr.ParsePrefix(f.Network); err != nil {
				return nil, fmt.Errorf("rete %q non valida: %w", f.Network, err)
			}
		}
		n, err := parseVLAN(vlan.Text)
		if err != nil {
			return nil, err
		}
		f.VLAN = n
		r, err := be.ListIPs(ctx, f)
		if err != nil {
			return nil, err
		}
		return func() { rows = r; t.SetLen(len(r)) }, nil
	}
	return v
}

// parseVLAN legge un numero di VLAN facoltativo.
func parseVLAN(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 4094 {
		return 0, fmt.Errorf("VLAN %q non valida: serve un numero tra 1 e 4094", s)
	}
	return n, nil
}

func yes(b bool) string {
	if b {
		return "sì"
	}
	return ""
}

// ---------- VLAN ----------

func newVLANView(a *App) *view {
	var rows []store.VLANInfo
	var members []store.VLANMember
	mt := NewDataTable([]Column{
		{Title: "Asset", Width: 200, Get: func(i int) string { return members[i].Asset }},
		{Title: "Tipo", Width: 120, Get: func(i int) string { return label(kindLabels, members[i].Kind) }},
		{Title: "Interfaccia", Width: 140, Get: func(i int) string { return members[i].Interface }},
		{Title: "Modo", Width: 90, Get: func(i int) string { return members[i].Mode }},
	})
	memTitle := widget.NewLabel("Membri: scegliere una VLAN")
	current := 0
	t := NewDataTable([]Column{
		{Title: "VLAN", Width: 70, Get: func(i int) string { return strconv.Itoa(rows[i].VLAN) }},
		{Title: "Nomi", Width: 180, Get: func(i int) string { return strings.Join(rows[i].Names, ", ") }},
		{Title: "Apparati", Width: 200, Get: func(i int) string { return strings.Join(rows[i].Devices, ", ") }},
		{Title: "Reti", Width: 180, Get: func(i int) string { return strings.Join(rows[i].Networks, ", ") }},
		{Title: "VNI", Width: 90, Get: func(i int) string { return joinInts(rows[i].VNIs) }},
		{Title: "Membri", Width: 70, Get: func(i int) string { return strconv.Itoa(rows[i].Count) }},
	})
	t.OnActivate = func(i int) {
		vl := rows[i].VLAN
		current = vl
		a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
			r, err := be.ListVLANs(ctx, vl)
			if err != nil {
				return nil, err
			}
			return func() {
				if current != vl {
					return
				}
				members = nil
				if len(r) > 0 {
					members = r[0].Members
				}
				memTitle.SetText(fmt.Sprintf("Membri della VLAN %d", vl))
				mt.SetLen(len(members))
			}, nil
		})
	}
	mapBtn := widget.NewButtonWithIcon("Mappa di questa VLAN", theme.VisibilityIcon(), func() {
		if current > 0 {
			a.mapv.showVLAN(current)
		}
	})
	split := container.NewVSplit(t.Widget(), container.NewBorder(container.NewBorder(nil, nil, nil, mapBtn, memTitle), nil, nil, nil, mt.Widget()))
	split.Offset = 0.55
	v := &view{title: "VLAN", icon: theme.GridIcon(), obj: split, table: t, name: "vlan"}
	v.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		r, err := be.ListVLANs(ctx, 0)
		if err != nil {
			return nil, err
		}
		return func() {
			rows = r
			t.SetLen(len(r))
			members, current = nil, 0
			mt.SetLen(0)
			memTitle.SetText("Membri: scegliere una VLAN")
		}, nil
	}
	return v
}

// ---------- VXLAN ----------

func newVXLANView(a *App) *view {
	var rows []store.VNIInfo
	t := NewDataTable([]Column{
		{Title: "VNI", Width: 80, Get: func(i int) string { return strconv.Itoa(rows[i].VNI) }},
		{Title: "VLAN", Width: 60, Get: func(i int) string { return itoa0(rows[i].VLAN) }},
		{Title: "VRF", Width: 100, Get: func(i int) string { return rows[i].VRF }},
		{Title: "VTEP", Width: 160, Get: func(i int) string { return rows[i].Device }},
		{Title: "Sorgente", Width: 130, Get: func(i int) string { return rows[i].SourceIP }},
		{Title: "VTEP remoti", Width: 220, Get: func(i int) string { return strings.Join(rows[i].RemoteVTEPs, ", ") }},
		{Title: "Reti", Width: 200, Get: func(i int) string { return strings.Join(rows[i].Networks, ", ") }},
	})
	t.OnActivate = func(i int) {
		if rows[i].DeviceID != "" {
			a.openAsset(rows[i].DeviceID)
		}
	}
	v := &view{title: "VXLAN", icon: theme.MoreHorizontalIcon(), obj: t.Widget(), table: t, name: "vxlan"}
	v.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		r, err := be.ListVNIs(ctx)
		if err != nil {
			return nil, err
		}
		return func() { rows = r; t.SetLen(len(r)) }, nil
	}
	return v
}

// ---------- Incongruenze ----------

type findingsView struct {
	*view
	a     *App
	rows  []store.FindingRow
	rule  *widget.SelectEntry
	state *widget.Select
	btns  map[string]*widget.Button
}

var (
	stateKeys   = []string{store.FindingsOpen, store.FindingsAccepted, store.FindingsActive, store.FindingsClosed, store.FindingsAll}
	stateLabels = map[string]string{
		store.FindingsOpen: "Aperte", store.FindingsAccepted: "Accettate", store.FindingsActive: "Aperte e accettate",
		store.FindingsClosed: "Chiuse", store.FindingsAll: "Tutte",
	}
)

func newFindingsView(a *App) *findingsView {
	fv := &findingsView{a: a, btns: map[string]*widget.Button{}}
	t := NewDataTable([]Column{
		{Title: "Gravità", Width: 80, Get: func(i int) string { return label(sevLabels, fv.rows[i].Severity) }},
		{Title: "Regola", Width: 170, Get: func(i int) string { return fv.rows[i].Rule }},
		{Title: "Descrizione", Width: 260, Get: func(i int) string { return fv.rows[i].Description }},
		{Title: "Soggetto", Width: 200, Get: func(i int) string {
			s, _ := findingSubject(fv.rows[i].Subject, fv.rows[i].Detail)
			return s
		}},
		{Title: "Dettaglio", Width: 280, Get: func(i int) string { return detailText(fv.rows[i].Detail) }},
		{Title: "Accettazione", Width: 220, Get: func(i int) string { return ackText(fv.rows[i]) }},
		{Title: "Aperta", Width: 140, Get: func(i int) string { return fmtTime(fv.rows[i].OpenedAt) },
			Key: func(i int) string { return sortKeyTime(fv.rows[i].OpenedAt) }},
		{Title: "Chiusa", Width: 140, Get: func(i int) string { return fmtTimePtr(fv.rows[i].ClosedAt) }},
	})
	// Un clic sceglie la riga (per i pulsanti); la scheda si apre con "Apri asset".
	t.OnActivate = func(int) { fv.updateButtons() }
	selected := func() (store.FindingRow, bool) {
		i := t.Selected()
		if i < 0 || i >= len(fv.rows) {
			return store.FindingRow{}, false
		}
		return fv.rows[i], true
	}
	mk := func(key, text string, icon fyne.Resource, f func(store.FindingRow)) {
		b := widget.NewButtonWithIcon(text, icon, func() {
			if r, ok := selected(); ok {
				f(r)
			}
		})
		b.Disable()
		fv.btns[key] = b
	}
	mk("open", "Apri asset", theme.DocumentIcon(), func(r store.FindingRow) {
		if _, id := findingSubject(r.Subject, r.Detail); id != "" {
			a.openAsset(id)
		}
	})
	mk("accept", "Accetta…", theme.ConfirmIcon(), a.acceptDialog)
	mk("unaccept", "Revoca accettazione", theme.CancelIcon(), func(r store.FindingRow) {
		a.mutate("accettazione revocata", func(ctx context.Context, be backend.Backend) error { return be.Unaccept(ctx, r.ID) }, nil)
	})
	mk("merge", "Unisci doppioni…", theme.ContentAddIcon(), a.duplicateMergeDialog)
	mk("distinct", "Sono distinti", theme.ContentClearIcon(), a.markDistinct)

	fv.rule = widget.NewSelectEntry(nil)
	fv.rule.SetPlaceHolder("Tutte le regole")
	fv.state = widget.NewSelect(optionLabels(stateKeys, stateLabels, ""), func(string) { fv.reload() })
	fv.state.SetSelected(stateLabels[store.FindingsOpen])
	fv.rule.OnSubmitted = func(string) { fv.reload() }
	fv.rule.OnChanged = func(s string) {
		// Scelta dal menu: ricarica; testo digitato: aspetta Invio.
		for _, o := range fv.ruleOptions() {
			if o == s {
				fv.reload()
				return
			}
		}
		if s == "" {
			fv.reload()
		}
	}
	top := container.NewBorder(nil, nil, widget.NewLabel("Regola"), fv.state, fv.rule)
	bar := container.NewHScroll(container.NewHBox(fv.btns["open"], widget.NewSeparator(), fv.btns["accept"], fv.btns["unaccept"],
		widget.NewSeparator(), fv.btns["merge"], fv.btns["distinct"]))
	fv.view = &view{title: "Incongruenze", icon: theme.WarningIcon(), table: t, name: "incongruenze",
		obj: container.NewBorder(container.NewVBox(top, bar), nil, nil, nil, t.Widget())}
	fv.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		rule := strings.TrimSpace(fv.rule.Text)
		st := keyFor(stateKeys, stateLabels, "", fv.state.Selected)
		rows, err := be.ListFindings(ctx, store.FindingFilter{State: st, Rule: rule})
		if err != nil {
			return nil, err
		}
		var opts []string
		if rule == "" {
			seen := map[string]bool{}
			for _, r := range rows {
				if !seen[r.Rule] {
					seen[r.Rule] = true
					opts = append(opts, r.Rule)
				}
			}
			sort.Strings(opts)
		}
		return func() {
			fv.rows = rows
			t.SetLen(len(rows))
			if opts != nil {
				fv.rule.SetOptions(opts)
			}
			fv.updateButtons()
		}, nil
	}
	return fv
}

// updateButtons accende i pulsanti adatti alla riga scelta.
func (fv *findingsView) updateButtons() {
	set := func(k string, on bool) {
		if on {
			fv.btns[k].Enable()
		} else {
			fv.btns[k].Disable()
		}
	}
	i := fv.table.Selected()
	if i < 0 || i >= len(fv.rows) {
		for k := range fv.btns {
			set(k, false)
		}
		return
	}
	r := fv.rows[i]
	_, assetID := findingSubject(r.Subject, r.Detail)
	open := r.ClosedAt == nil
	w := fv.a.canWrite()
	_, _, _, _, pair := pairIDs(r)
	set("open", assetID != "")
	set("accept", w && open && !r.Accepted)
	set("unaccept", w && open && r.AckAt != nil)
	set("merge", w && open && pair)
	set("distinct", w && open && pair)
}

func (fv *findingsView) ruleOptions() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range fv.rows {
		if !seen[r.Rule] {
			seen[r.Rule] = true
			out = append(out, r.Rule)
		}
	}
	return out
}

func (fv *findingsView) reload() {
	if fv.view != nil && fv.a.be != nil {
		fv.a.refresh(fv.view)
	}
}

// showRule apre le incongruenze aperte di una regola.
func (fv *findingsView) showRule(rule string) {
	ch, sc := fv.rule.OnChanged, fv.state.OnChanged
	fv.rule.OnChanged, fv.state.OnChanged = nil, nil
	fv.rule.SetText(rule)
	fv.state.SetSelected(stateLabels[store.FindingsOpen])
	fv.rule.OnChanged, fv.state.OnChanged = ch, sc
	fv.table.Filter.SetText("")
	fv.a.show(fv.view)
}

// ---------- Collegamenti ----------

func newLinksView(a *App) *view {
	var rows []store.LinkRow
	t := NewDataTable([]Column{
		{Title: "Apparato", Width: 180, Get: func(i int) string { return rows[i].LocalAsset }},
		{Title: "Porta", Width: 110, Get: func(i int) string { return rows[i].LocalPort }},
		{Title: "Remoto", Width: 200, Get: func(i int) string { return rows[i].RemoteAsset }},
		{Title: "Tipo remoto", Width: 120, Get: func(i int) string { return label(kindLabels, rows[i].RemoteKind) }},
		{Title: "Porta remota", Width: 110, Get: func(i int) string { return rows[i].RemotePort }},
		{Title: "Metodo", Width: 100, Get: func(i int) string { return label(methodLabels, rows[i].Method) }},
		{Title: "VLAN", Width: 60, Get: func(i int) string { return itoa0(rows[i].VLAN) }},
		{Title: "Ultimo visto", Width: 140, Get: func(i int) string { return fmtTime(rows[i].LastSeen) },
			Key: func(i int) string { return sortKeyTime(rows[i].LastSeen) }},
	})
	t.OnActivate = func(i int) {
		if id := rows[i].RemoteID; id != "" {
			a.openAsset(id)
		}
	}
	methods := []string{"", "lldp", "cdp", "fdb"}
	method := widget.NewSelect(optionLabels(methods, methodLabels, "Tutti i metodi"), nil)
	method.SetSelectedIndex(0)
	v := &view{title: "Collegamenti", icon: theme.MailForwardIcon(), table: t, name: "collegamenti"}
	method.OnChanged = func(string) { a.refresh(v) }
	v.obj = container.NewBorder(container.NewHBox(method), nil, nil, nil, t.Widget())
	v.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		r, err := be.ListLinks(ctx, keyFor(methods, methodLabels, "Tutti i metodi", method.Selected))
		if err != nil {
			return nil, err
		}
		return func() { rows = r; t.SetLen(len(r)) }, nil
	}
	return v
}

// ---------- Scansioni ----------

func newScansView(a *App) *view {
	var rows []store.ScanRow
	t := NewDataTable([]Column{
		{Title: "Inizio", Width: 140, Get: func(i int) string { return fmtTime(rows[i].StartedAt) },
			Key: func(i int) string { return sortKeyTime(rows[i].StartedAt) }},
		{Title: "Fine", Width: 140, Get: func(i int) string { return fmtTimePtr(rows[i].FinishedAt) }},
		{Title: "Collettore", Width: 100, Get: func(i int) string { return rows[i].Collector }},
		{Title: "Target", Width: 200, Get: func(i int) string { return rows[i].Target }},
		{Title: "Esito", Width: 80, Get: func(i int) string { return rows[i].Status }},
		{Title: "Statistiche", Width: 420, Get: func(i int) string { return statsText(rows[i].Stats) }},
	})
	v := &view{title: "Scansioni", icon: theme.HistoryIcon(), obj: t.Widget(), table: t, name: "scansioni"}
	v.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		r, err := be.ListScans(ctx, 500)
		if err != nil {
			return nil, err
		}
		return func() { rows = r; t.SetLen(len(r)) }, nil
	}
	return v
}
