package gui

// Funzioni di gestione nell'interfaccia: azioni sugli asset, accettazione
// delle incongruenze, doppioni, reti, registro delle azioni.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/store"
)

// canWrite dice se la connessione corrente permette la gestione.
func (a *App) canWrite() bool { return a.be != nil && a.be.CanWrite() }

// readOnlyHint spiega perché i pulsanti di gestione sono spenti.
const readOnlyHint = "Sola lettura: il server non ha api.write attivo"

// mutate esegue un'azione di gestione in background; se riesce, aggiorna
// le viste e le schede aperte e chiama done (sul thread dell'interfaccia).
func (a *App) mutate(desc string, f func(ctx context.Context, be backend.Backend) error, done func()) {
	if a.be == nil {
		return
	}
	if !a.canWrite() {
		a.showError(backend.ErrReadOnly)
		return
	}
	a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		if err := f(ctx, be); err != nil {
			return nil, err
		}
		return func() {
			a.lastAction = desc + " alle " + time.Now().Format("15:04:05")
			a.setStatus("")
			if done != nil {
				done()
			}
			a.afterChange()
		}, nil
	})
}

// afterChange ricarica la scheda visibile, il pannello dell'inventario e le
// finestre degli asset (chiudendo quelle di asset spariti, es. dopo un'unione).
func (a *App) afterChange() {
	a.RefreshCurrent()
	if id := a.inventory.shown; id != "" {
		a.inventory.showDetail(id)
	}
	for id, w := range a.assetWins {
		id, w := id, w
		a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
			d, err := be.GetAsset(ctx, id)
			if errors.Is(err, backend.ErrNotFound) {
				return func() { w.Close() }, nil
			}
			if err != nil {
				return nil, err
			}
			return func() {
				if a.assetWins[id] == w {
					w.SetTitle(assetWinTitle(d))
					w.SetContent(shrinkable(assetDetailContent(a, d, false), mainMinCap))
				}
			}, nil
		})
	}
}

// writeButton crea un pulsante di gestione, spento in sola lettura.
func (a *App) writeButton(text string, icon fyne.Resource, f func()) *widget.Button {
	b := widget.NewButtonWithIcon(text, icon, f)
	if !a.canWrite() {
		b.Disable()
	}
	return b
}

// ---------- Azioni sull'asset ----------

var kindKeys = []string{"physical", "vm", "container", "netdev", "hypervisor", "unknown"}

func kindSelect(current string) *widget.Select {
	s := widget.NewSelect(optionLabels(kindKeys, kindLabels, ""), nil)
	s.SetSelected(label(kindLabels, current))
	return s
}

func selectedKind(s *widget.Select) string { return keyFor(kindKeys, kindLabels, "", s.Selected) }

// assetActions è la barra di gestione di una scheda asset.
func assetActions(a *App, d *store.AssetDetail) fyne.CanvasObject {
	items := []fyne.CanvasObject{
		a.writeButton("Modifica…", theme.DocumentCreateIcon(), func() { a.editAssetDialog(d) }),
	}
	switch d.Status {
	case "provisional":
		items = append(items, a.writeButton("Conferma…", theme.ConfirmIcon(), func() { a.confirmAssetDialog(d) }))
	case "retired", "stale":
		items = append(items, a.writeButton("Riattiva", theme.MediaReplayIcon(), func() {
			a.mutate("asset riattivato", func(ctx context.Context, be backend.Backend) error { return be.Reactivate(ctx, d.ID) }, nil)
		}))
	}
	if d.Status != "retired" {
		items = append(items, a.writeButton("Ritira", theme.DeleteIcon(), func() {
			a.showConfirm("Ritirare l'asset?",
				fmt.Sprintf("%s esce dall'inventario e dalla mappa ma resta nello storico.\nSe una sorgente lo vede ancora, torna attivo alla scansione successiva.", oneLine(d.Name)),
				func(ok bool) {
					if ok {
						a.mutate("asset ritirato", func(ctx context.Context, be backend.Backend) error { return be.Retire(ctx, d.ID) }, nil)
					}
				})
		}))
		items = append(items, a.writeButton("Unisci…", theme.ContentAddIcon(), func() { a.mergeDialog(d) }))
	}
	if len(d.Refs) > 1 {
		items = append(items, a.writeButton("Separa…", theme.ContentCutIcon(), func() { a.splitDialog(d) }))
	}
	if !a.canWrite() {
		items = append(items, widget.NewLabel(readOnlyHint))
	}
	return container.NewHScroll(container.NewHBox(items...))
}

func (a *App) editAssetDialog(d *store.AssetDetail) {
	name := widget.NewEntry()
	name.SetText(d.Name)
	locked := widget.NewCheck("non lasciarlo cambiare dalle scansioni", nil)
	locked.SetChecked(d.NameLocked)
	name.OnChanged = func(s string) {
		if strings.TrimSpace(s) != d.Name {
			locked.SetChecked(true)
		}
	}
	owner := widget.NewEntry()
	owner.SetText(d.Owner)
	owner.SetPlaceHolder("persona, gruppo o servizio responsabile")
	kind := kindSelect(d.Kind)
	notes := widget.NewMultiLineEntry()
	notes.SetText(d.Notes)
	notes.SetMinRowsVisible(5)
	notes.Wrapping = fyne.TextWrapWord
	items := []*widget.FormItem{
		widget.NewFormItem("Nome", name),
		widget.NewFormItem("", locked),
		widget.NewFormItem("Tipo", kind),
		widget.NewFormItem("Proprietario", owner),
		widget.NewFormItem("Note", notes),
	}
	dl := a.formModal("Modifica "+ellipsize(oneLine(d.Name), 40), "Salva", "Annulla", items, func(ok bool) {
		if !ok {
			return
		}
		p := store.AssetPatch{}
		if n := strings.TrimSpace(name.Text); n != d.Name {
			p.Name = &n
		}
		if l := locked.Checked; l != d.NameLocked || p.Name != nil {
			p.NameLocked = &l
		}
		if o := owner.Text; o != d.Owner {
			p.Owner = &o
		}
		if k := selectedKind(kind); k != "" && k != d.Kind {
			p.Kind = &k
		}
		if n := notes.Text; n != d.Notes {
			p.Notes = &n
		}
		if p == (store.AssetPatch{}) {
			return
		}
		a.mutate("asset modificato", func(ctx context.Context, be backend.Backend) error { return be.EditAsset(ctx, d.ID, p) }, nil)
	})
	dl.Resize(fyne.NewSize(560, 440))
	dl.Show()
	dl.Focus(name)
}

func (a *App) confirmAssetDialog(d *store.AssetDetail) {
	kind := kindSelect(d.Kind)
	if d.Kind == "unknown" {
		kind.SetSelected(label(kindLabels, "physical"))
	}
	name := widget.NewEntry()
	name.SetText(d.Name)
	info := widget.NewLabel("L'indirizzo è stato visto solo dalle scansioni. Confermandolo diventa un asset\nattivo: le scansioni successive lo riconosceranno e l'avviso si chiude.")
	dl := a.formModal("Conferma "+ellipsize(oneLine(d.Name), 40), "Conferma", "Annulla", []*widget.FormItem{
		widget.NewFormItem("", info),
		widget.NewFormItem("Tipo", kind),
		widget.NewFormItem("Nome", name),
	}, func(ok bool) {
		if !ok {
			return
		}
		k, n := selectedKind(kind), strings.TrimSpace(name.Text)
		if n == d.Name {
			n = ""
		}
		a.mutate("asset confermato", func(ctx context.Context, be backend.Backend) error { return be.ConfirmAsset(ctx, d.ID, k, n) }, nil)
	})
	dl.Resize(fyne.NewSize(560, 300))
	dl.Show()
}

// mergeDialog cerca l'altro asset e decide chi resta.
func (a *App) mergeDialog(d *store.AssetDetail) {
	var found []store.AssetRow
	chosen := -1
	results := widget.NewList(func() int { return len(found) },
		func() fyne.CanvasObject {
			l := widget.NewLabel("")
			l.Truncation = fyne.TextTruncateEllipsis
			return l
		},
		func(i widget.ListItemID, o fyne.CanvasObject) {
			if i < len(found) {
				r := found[i]
				o.(*widget.Label).SetText(oneLine(fmt.Sprintf("%s · %s · %s · %s", r.Name, label(kindLabels, r.Kind), label(statusLabels, r.Status), strings.Join(r.IPs, ", "))))
			}
		})
	dir := widget.NewRadioGroup([]string{"resta questo, l'altro vi confluisce", "resta l'altro, questo vi confluisce"}, nil)
	dir.SetSelected(dir.Options[0])
	dir.Required = true
	note := widget.NewLabel("Cercare l'asset da unire per nome o indirizzo.")
	note.Wrapping = fyne.TextWrapWord
	var mergeBtn *widget.Button
	results.OnSelected = func(i widget.ListItemID) {
		chosen = i
		if i < len(found) {
			note.SetText("Scelto: " + oneLine(found[i].Name))
			mergeBtn.Enable()
		}
	}
	search := widget.NewEntry()
	search.SetPlaceHolder("nome o indirizzo")
	doSearch := func() {
		q := strings.TrimSpace(search.Text)
		if q == "" {
			return
		}
		a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
			rows, err := be.ListAssets(ctx, store.AssetFilter{Query: q, Limit: 200})
			if err != nil {
				return nil, err
			}
			var out []store.AssetRow
			for _, r := range rows {
				if r.ID != d.ID {
					out = append(out, r)
				}
			}
			return func() {
				found, chosen = out, -1
				results.UnselectAll()
				results.Refresh()
				mergeBtn.Disable()
				if len(out) == 0 {
					note.SetText("Nessun altro asset corrisponde")
				} else {
					note.SetText(fmt.Sprintf("%d risultati: sceglierne uno", len(out)))
				}
			}, nil
		})
	}
	search.OnSubmitted = func(string) { doSearch() }
	top := container.NewVBox(
		widget.NewLabel("Unire "+ellipsize(oneLine(d.Name), 50)+" con un altro asset che descrive la stessa macchina."),
		container.NewBorder(nil, nil, nil, widget.NewButtonWithIcon("", theme.SearchIcon(), doSearch), search),
	)
	var dl *modal
	mergeBtn = widget.NewButtonWithIcon("Unisci", theme.ConfirmIcon(), func() {
		if chosen < 0 || chosen >= len(found) {
			return
		}
		other := found[chosen]
		src, dst := other.ID, d.ID
		if dir.Selected == dir.Options[1] {
			src, dst = d.ID, other.ID
		}
		dl.Hide()
		a.mutate("asset uniti", func(ctx context.Context, be backend.Backend) error { return be.Merge(ctx, src, dst) }, nil)
	})
	mergeBtn.Importance = widget.HighImportance
	mergeBtn.Disable()
	cancel := widget.NewButtonWithIcon("Annulla", theme.CancelIcon(), func() { dl.Hide() })
	bottom := container.NewVBox(note, dir, container.NewCenter(container.NewHBox(cancel, mergeBtn)))
	content := container.NewBorder(top, bottom, nil, nil, results)
	dl = a.newModal(nil, "Unisci asset", content)
	dl.Resize(fyne.NewSize(640, 480))
	dl.Show()
	dl.Focus(search)
}

func (a *App) splitDialog(d *store.AssetDetail) {
	refs := widget.NewRadioGroup(d.Refs, nil)
	refs.Required = true
	info := widget.NewLabel("Il riferimento scelto diventa un asset a sé, con gli indirizzi raccolti da quella sorgente;\nil resto arriva alla prossima scansione. I due asset restano marcati come distinti.")
	a.formModal("Separa "+ellipsize(oneLine(d.Name), 40), "Separa", "Annulla", []*widget.FormItem{
		widget.NewFormItem("", info),
		widget.NewFormItem("Riferimento", refs),
	}, func(ok bool) {
		if !ok || refs.Selected == "" {
			return
		}
		ref := refs.Selected
		a.mutate("riferimento separato", func(ctx context.Context, be backend.Backend) error {
			_, err := be.Split(ctx, d.ID, ref)
			return err
		}, nil)
	}).Show()
}

// ---------- Incongruenze ----------

// acceptDialog accetta un'incongruenza: nota obbligatoria, scadenza facoltativa.
func (a *App) acceptDialog(f store.FindingRow) {
	note := widget.NewMultiLineEntry()
	note.SetPlaceHolder("motivo: perché il rischio è accettato, chi lo ha deciso")
	note.SetMinRowsVisible(4)
	note.Wrapping = fyne.TextWrapWord
	until := widget.NewEntry()
	until.SetPlaceHolder("AAAA-MM-GG, vuoto = finché la condizione resta")
	subj, _ := findingSubject(f.Subject, f.Detail)
	dl := a.formModal("Accetta l'incongruenza", "Accetta", "Annulla", []*widget.FormItem{
		widget.NewFormItem("Regola", widget.NewLabel(f.Rule)),
		widget.NewFormItem("Soggetto", widget.NewLabel(ellipsize(oneLine(subj), 60))),
		widget.NewFormItem("Nota", note),
		widget.NewFormItem("Scadenza", until),
	}, func(ok bool) {
		if !ok {
			return
		}
		u, err := parseDay(until.Text)
		if err != nil {
			a.showError(err)
			return
		}
		n := note.Text
		a.mutate("incongruenza accettata", func(ctx context.Context, be backend.Backend) error { return be.Accept(ctx, f.ID, n, u) }, nil)
	})
	dl.Resize(fyne.NewSize(560, 380))
	dl.Show()
	dl.Focus(note)
}

// parseDay legge una data facoltativa: vale fino a fine giornata, ora locale.
func parseDay(s string) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	t, err := time.ParseInLocation("2006-01-02", s, time.Local)
	if err != nil {
		return nil, fmt.Errorf("data %q non valida: usare AAAA-MM-GG", s)
	}
	t = t.Add(24*time.Hour - time.Second)
	return &t, nil
}

// pairIDs legge i due asset di una proposta di doppione.
func pairIDs(f store.FindingRow) (a, b, nameA, nameB string, ok bool) {
	if f.Rule != store.RuleDuplicate {
		return
	}
	var d struct {
		A     string `json:"a"`
		B     string `json:"b"`
		NameA string `json:"name_a"`
		NameB string `json:"name_b"`
	}
	if json.Unmarshal(f.Detail, &d) != nil || d.A == "" || d.B == "" {
		return
	}
	return d.A, d.B, d.NameA, d.NameB, true
}

func (a *App) duplicateMergeDialog(f store.FindingRow) {
	ida, idb, na, nb, ok := pairIDs(f)
	if !ok {
		return
	}
	opts := []string{"resta " + ellipsize(oneLine(na), 40), "resta " + ellipsize(oneLine(nb), 40)}
	if opts[0] == opts[1] {
		opts[0] += " (primo)"
		opts[1] += " (secondo)"
	}
	keep := widget.NewRadioGroup(opts, nil)
	keep.Required = true
	keep.SetSelected(opts[0])
	a.formModal("Unisci i doppioni", "Unisci", "Annulla", []*widget.FormItem{
		widget.NewFormItem("", widget.NewLabel("I due asset descrivono la stessa macchina: quale resta?")),
		widget.NewFormItem("", keep),
	}, func(ok bool) {
		if !ok {
			return
		}
		src, dst := idb, ida
		if keep.Selected == opts[1] {
			src, dst = ida, idb
		}
		a.mutate("doppioni uniti", func(ctx context.Context, be backend.Backend) error { return be.Merge(ctx, src, dst) }, nil)
	}).Show()
}

func (a *App) markDistinct(f store.FindingRow) {
	ida, idb, na, nb, ok := pairIDs(f)
	if !ok {
		return
	}
	a.showConfirm("Sono macchine diverse?",
		fmt.Sprintf("%s e %s non verranno più proposti come doppioni né uniti in automatico.", oneLine(na), oneLine(nb)),
		func(ok bool) {
			if ok {
				a.mutate("marcati come distinti", func(ctx context.Context, be backend.Backend) error { return be.Distinct(ctx, ida, idb) }, nil)
			}
		})
}

// ---------- Reti ----------

type networksView struct {
	*view
	a    *App
	rows []store.NetworkRow
	btns []*widget.Button
}

func newNetworksView(a *App) *networksView {
	nv := &networksView{a: a}
	t := NewDataTable([]Column{
		{Title: "Rete", Width: 170, Get: func(i int) string { return nv.rows[i].CIDR }},
		{Title: "VLAN", Width: 60, Get: func(i int) string { return itoa0(nv.rows[i].VLANID) }},
		{Title: "VNI", Width: 80, Get: func(i int) string { return itoa0(nv.rows[i].VNI) }},
		{Title: "Nome", Width: 180, Get: func(i int) string { return nv.rows[i].Name }},
		{Title: "Sito", Width: 120, Get: func(i int) string { return nv.rows[i].Site }},
		{Title: "Gateway", Width: 140, Get: func(i int) string { return nv.rows[i].Gateway }},
		{Title: "Origine", Width: 110, Get: func(i int) string { return originLabel(string(nv.rows[i].Origin)) }},
		{Title: "Indirizzi", Width: 80, Get: func(i int) string { return strconv.Itoa(nv.rows[i].IPs) }},
	})
	sel := func() (store.NetworkRow, bool) {
		i := t.Selected()
		if i < 0 || i >= len(nv.rows) {
			a.setStatus("Scegliere prima una rete")
			return store.NetworkRow{}, false
		}
		return nv.rows[i], true
	}
	add := widget.NewButtonWithIcon("Nuova…", theme.ContentAddIcon(), func() { a.networkDialog(nil) })
	edit := widget.NewButtonWithIcon("Modifica…", theme.DocumentCreateIcon(), func() {
		if n, ok := sel(); ok {
			a.networkDialog(&n)
		}
	})
	del := widget.NewButtonWithIcon("Elimina", theme.DeleteIcon(), func() {
		n, ok := sel()
		if !ok {
			return
		}
		a.showConfirm("Eliminare la rete?", fmt.Sprintf("%s (%d indirizzi). Gli indirizzi passano alla rete più specifica che resta.", n.CIDR, n.IPs),
			func(ok bool) {
				if ok {
					a.mutate("rete eliminata", func(ctx context.Context, be backend.Backend) error { return be.RemoveNetwork(ctx, n.ID) }, nil)
				}
			})
	})
	ips := widget.NewButtonWithIcon("Indirizzi", theme.StorageIcon(), func() {
		if n, ok := sel(); ok {
			a.showIPsIn(n.CIDR)
		}
	})
	nv.btns = []*widget.Button{add, edit, del}
	nv.view = &view{title: "Reti", icon: theme.GridIcon(), table: t, name: "reti",
		obj: t.Widget(add, edit, del, ips)}
	nv.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		rows, err := be.Networks(ctx)
		if err != nil {
			return nil, err
		}
		return func() {
			nv.rows = rows
			t.SetLen(len(rows))
			for _, b := range nv.btns {
				if a.canWrite() {
					b.Enable()
				} else {
					b.Disable()
				}
			}
		}, nil
	}
	return nv
}

func originLabel(o string) string {
	switch o {
	case "manual":
		return "a mano"
	case "declared":
		return "configurazione"
	case "imported":
		return "importata"
	case "discovered":
		return "scoperta"
	}
	return o
}

// networkDialog crea (n nil) o modifica una rete.
func (a *App) networkDialog(n *store.NetworkRow) {
	cidr := widget.NewEntry()
	cidr.SetPlaceHolder("10.10.0.0/24 o 2001:db8::/64")
	vlan, vni, name, site, gw := widget.NewEntry(), widget.NewEntry(), widget.NewEntry(), widget.NewEntry(), widget.NewEntry()
	vlan.SetPlaceHolder("1-4094, facoltativa")
	vni.SetPlaceHolder("VNI VXLAN, facoltativo")
	gw.SetPlaceHolder("facoltativo, dentro la rete")
	title := "Nuova rete"
	if n != nil {
		title = "Modifica " + n.CIDR
		cidr.SetText(n.CIDR)
		cidr.Disable()
		vlan.SetText(itoa0(n.VLANID))
		vni.SetText(itoa0(n.VNI))
		name.SetText(n.Name)
		site.SetText(n.Site)
		gw.SetText(n.Gateway)
	}
	dl := a.formModal(title, "Salva", "Annulla", []*widget.FormItem{
		widget.NewFormItem("Rete (CIDR)", cidr),
		widget.NewFormItem("VLAN", vlan),
		widget.NewFormItem("VNI", vni),
		widget.NewFormItem("Nome", name),
		widget.NewFormItem("Sito", site),
		widget.NewFormItem("Gateway", gw),
	}, func(ok bool) {
		if !ok {
			return
		}
		in, err := networkInput(cidr.Text, vlan.Text, vni.Text, name.Text, site.Text, gw.Text)
		if err != nil {
			a.showError(err)
			return
		}
		if n == nil {
			a.mutate("rete creata", func(ctx context.Context, be backend.Backend) error {
				_, err := be.CreateNetwork(ctx, in)
				return err
			}, nil)
			return
		}
		id := n.ID
		in.CIDR = ""
		a.mutate("rete modificata", func(ctx context.Context, be backend.Backend) error { return be.EditNetwork(ctx, id, in) }, nil)
	})
	dl.Resize(fyne.NewSize(480, 360))
	dl.Show()
	if n == nil {
		dl.Focus(cidr)
	} else {
		dl.Focus(name)
	}
}

func networkInput(cidr, vlan, vni, name, site, gw string) (store.NetworkInput, error) {
	in := store.NetworkInput{CIDR: strings.TrimSpace(cidr), Name: name, Site: site, Gateway: strings.TrimSpace(gw)}
	num := func(field, s string) (int, error) {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, nil
		}
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 {
			return 0, fmt.Errorf("%s %q non è un numero valido", field, s)
		}
		return v, nil
	}
	var err error
	if in.VLANID, err = num("VLAN", vlan); err != nil {
		return in, err
	}
	if in.VNI, err = num("VNI", vni); err != nil {
		return in, err
	}
	return in, nil
}

// ---------- Registro ----------

var actionLabels = map[string]string{
	store.ActAssetEdit: "modifica asset", store.ActAssetConfirm: "conferma provvisorio", store.ActAssetRetire: "ritiro",
	store.ActAssetReactivate: "riattivazione", store.ActAssetMerge: "unione", store.ActAssetAutoMerge: "unione automatica",
	store.ActAssetSplit: "separazione", store.ActDistinct: "distinti", store.ActFindingAck: "accettazione",
	store.ActFindingUnack: "revoca accettazione", store.ActNetworkAdd: "nuova rete", store.ActNetworkEdit: "modifica rete",
	store.ActNetworkDelete: "eliminazione rete", store.ActVulnCheck: "controllo vulnerabilità",
}

func newActionsView(a *App) *view {
	var rows []store.ActionRow
	t := NewDataTable([]Column{
		{Title: "Quando", Width: 150, Get: func(i int) string { return rows[i].At.Local().Format("2006-01-02 15:04:05") },
			Key: func(i int) string { return sortKeyTime(rows[i].At) }},
		{Title: "Chi", Width: 170, Get: func(i int) string { return rows[i].Actor }},
		{Title: "Azione", Width: 150, Get: func(i int) string { return label(actionLabels, rows[i].Action) }},
		{Title: "Soggetto", Width: 260, Get: func(i int) string { return rows[i].Target }},
		{Title: "Esito", Width: 220, Get: func(i int) string { return rows[i].Result }},
		{Title: "Richiesta", Width: 300, Get: func(i int) string { return string(rows[i].Request) }},
	})
	t.OnActivate = func(i int) {
		if id, ok := strings.CutPrefix(rows[i].Target, "asset:"); ok {
			a.openAsset(id)
		}
	}
	v := &view{title: "Registro", icon: theme.FileTextIcon(), obj: t.Widget(), table: t, name: "registro"}
	v.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		r, err := be.Actions(ctx, 2000, "")
		if err != nil {
			return nil, err
		}
		return func() { rows = r; t.SetLen(len(r)) }, nil
	}
	return v
}
