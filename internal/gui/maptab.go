package gui

import (
	"context"
	"fmt"
	"image/color"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/store"
)

// mapTab è la scheda della mappa: filtri, mappa e pannello del nodo scelto.
type mapTab struct {
	*view
	a      *App
	m      *MapView
	vlan   *widget.Entry
	vms    *widget.Check
	layout *widget.Select
	search *widget.Entry
	info   *fyne.Container
	note   *widget.Label
}

func newMapTab(a *App) *mapTab {
	t := &mapTab{a: a, m: NewMapView()}
	t.vlan = widget.NewEntry()
	t.vlan.SetPlaceHolder("VLAN")
	t.vms = widget.NewCheck("VM", nil)
	t.vms.SetChecked(true)
	t.layout = widget.NewSelect([]string{LayoutForce, LayoutConcentric, LayoutGrid}, nil)
	t.layout.SetSelected(LayoutForce)
	t.search = widget.NewEntry()
	t.search.SetPlaceHolder("Trova nome o IP")
	t.note = widget.NewLabel("")
	t.info = container.NewVBox(widget.NewLabel("Clic su un nodo per i dettagli,\ndoppio clic per la scheda."))

	t.view = &view{title: "Mappa", icon: theme.VisibilityIcon(), name: "mappa"}
	reload := func() { a.refresh(t.view) }
	t.vlan.OnSubmitted = func(string) { reload() }
	t.vms.OnChanged = func(bool) { reload() }
	t.layout.OnChanged = func(s string) { t.m.Relayout(s) }
	find := func() {
		if q := strings.TrimSpace(t.search.Text); q != "" && !t.m.Find(q) {
			t.note.SetText(fmt.Sprintf("%q non è nella mappa", q))
		}
	}
	t.search.OnSubmitted = func(string) { find() }
	t.m.OnSelect = t.showNode
	t.m.OnOpen = a.openAsset

	vlanBox := container.NewGridWrap(fyne.NewSize(80, t.vlan.MinSize().Height), t.vlan)
	searchBox := container.NewGridWrap(fyne.NewSize(200, t.search.MinSize().Height), t.search)
	bar := container.NewHBox(
		widget.NewLabel("VLAN"), vlanBox, t.vms,
		widget.NewButtonWithIcon("", theme.ViewRefreshIcon(), reload),
		widget.NewSeparator(), t.layout,
		widget.NewButtonWithIcon("Adatta", theme.ZoomFitIcon(), t.m.Fit),
		widget.NewButtonWithIcon("", theme.ZoomInIcon(), func() { t.zoom(1.25) }),
		widget.NewButtonWithIcon("", theme.ZoomOutIcon(), func() { t.zoom(0.8) }),
		widget.NewSeparator(), searchBox, widget.NewButtonWithIcon("", theme.SearchIcon(), find),
	)
	side := container.NewBorder(legend(), t.note, nil, nil, container.NewVScroll(t.info))
	split := container.NewHSplit(t.m, side)
	split.Offset = 0.78
	t.view.obj = container.NewBorder(container.NewHScroll(bar), nil, nil, nil, split)
	t.view.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		vl, err := parseVLAN(t.vlan.Text)
		if err != nil {
			return nil, err
		}
		g, err := be.Map(ctx, vl, t.vms.Checked)
		if err != nil {
			return nil, err
		}
		return func() { t.setGraph(g, vl) }, nil
	}
	return t
}

func (t *mapTab) setGraph(g *store.MapGraph, vlan int) {
	t.m.SetGraph(g, t.layout.Selected)
	note := fmt.Sprintf("%d nodi, %d collegamenti", len(g.Nodes), len(g.Edges))
	if vlan > 0 {
		note += fmt.Sprintf(" · VLAN %d", vlan)
	}
	if g.Truncated {
		note += fmt.Sprintf(" · troncata a %d nodi: filtrare per VLAN o togliere le VM", store.MaxMapNodes)
	}
	t.note.SetText(note)
	t.note.Wrapping = fyne.TextWrapWord
	t.showNode(-1)
}

func (t *mapTab) zoom(f float32) {
	s := t.m.Size()
	t.m.ZoomAt(fyne.NewPos(s.Width/2, s.Height/2), f)
}

// showVLAN apre la mappa filtrata su una VLAN.
func (t *mapTab) showVLAN(vlan int) {
	t.vlan.SetText(fmt.Sprint(vlan))
	t.a.show(t.view)
}

func (t *mapTab) showNode(i int) {
	n, ok := t.m.Node(i)
	if !ok {
		t.info.Objects = []fyne.CanvasObject{widget.NewLabel("Clic su un nodo per i dettagli,\ndoppio clic per la scheda.")}
		t.info.Refresh()
		return
	}
	name := widget.NewLabelWithStyle(oneLine(n.Label), fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	name.Wrapping = fyne.TextWrapWord
	lines := []string{label(kindLabels, n.Kind) + " · " + label(statusLabels, n.Status)}
	if n.IP != "" {
		lines = append(lines, n.IP)
	}
	if n.Findings > 0 {
		lines = append(lines, fmt.Sprintf("%d incongruenze (%d avvisi)", n.Findings, n.Warnings))
	}
	body := widget.NewLabel(strings.Join(lines, "\n"))
	body.Wrapping = fyne.TextWrapWord
	objs := []fyne.CanvasObject{name, body,
		widget.NewButtonWithIcon("Apri scheda", theme.DocumentIcon(), func() { t.a.openAsset(n.ID) })}
	nb := t.m.Neighbors(i)
	sort.SliceStable(nb, func(x, y int) bool { return naturalLess(nb[x].Node.Label, nb[y].Node.Label) })
	if len(nb) > 0 {
		objs = append(objs, widget.NewSeparator(), widget.NewLabel(fmt.Sprintf("Collegamenti (%d)", len(nb))))
		const maxShown = 60
		for k, x := range nb {
			if k == maxShown {
				objs = append(objs, widget.NewLabel(fmt.Sprintf("… e altri %d", len(nb)-maxShown)))
				break
			}
			x := x
			text := oneLine(x.Node.Label)
			if x.Label != "" {
				text += "  (" + oneLine(x.Label) + ")"
			}
			if x.Kind == "hosted" {
				text += "  · ospite"
			}
			b := widget.NewButton(ellipsize(text, 48), func() {
				if j := t.m.index(x.Node.ID); j >= 0 {
					t.m.Select(j, true)
				}
			})
			b.Alignment = widget.ButtonAlignLeading
			objs = append(objs, b)
		}
	}
	t.info.Objects = objs
	t.info.Refresh()
}

func legend() fyne.CanvasObject {
	var items []fyne.CanvasObject
	for _, k := range []string{"netdev", "hypervisor", "physical", "vm", "container", "unknown"} {
		c := canvas.NewCircle(kindColor[k])
		items = append(items, container.NewHBox(dot(c), widget.NewLabel(label(kindLabels, k))))
	}
	ring := func(col color.Color, text string) fyne.CanvasObject {
		c := canvas.NewCircle(color.Transparent)
		c.StrokeColor, c.StrokeWidth = col, 2.5
		return container.NewHBox(dot(c), widget.NewLabel(text))
	}
	items = append(items, ring(colWarn, "con avvisi"), ring(colProv, "provvisorio"))
	return container.NewGridWithColumns(2, items...)
}

// dot centra in verticale un pallino da 12 px accanto a un'etichetta.
func dot(c *canvas.Circle) fyne.CanvasObject {
	return container.NewCenter(container.NewGridWrap(fyne.NewSize(12, 12), c))
}
