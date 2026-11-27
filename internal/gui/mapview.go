package gui

import (
	"image/color"
	"math"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/graphlayout"
	"netdesk/internal/store"
)

// Layout della mappa.
const (
	LayoutForce      = "Forze"
	LayoutConcentric = "Anelli per tipo"
	LayoutGrid       = "Griglia"
)

var (
	kindColor = map[string]color.NRGBA{
		"netdev":     {0xff, 0xb3, 0x47, 0xff},
		"hypervisor": {0x4c, 0xc3, 0x8a, 0xff},
		"vm":         {0x7f, 0xd3, 0xff, 0xff},
		"container":  {0xa9, 0x8b, 0xff, 0xff},
		"physical":   {0xe6, 0xed, 0xf7, 0xff},
		"unknown":    {0x9f, 0xb0, 0xc8, 0xff},
	}
	kindRank = map[string]int{"netdev": 0, "hypervisor": 1, "physical": 2, "unknown": 3, "container": 4, "vm": 5}

	colWarn      = color.NRGBA{0xef, 0x6b, 0x6b, 0xff}
	colProv      = color.NRGBA{0xf2, 0xb8, 0x4b, 0xff}
	colSelect    = color.NRGBA{0xff, 0xff, 0xff, 0xff}
	colEdgeL2    = color.NRGBA{0x4a, 0x6a, 0x96, 0xff}
	colEdgeFDB   = color.NRGBA{0x5d, 0x6b, 0x80, 0xc0}
	colEdgeHost  = color.NRGBA{0x2f, 0x8a, 0x62, 0xff}
	colEdgeSel   = color.NRGBA{0xff, 0xb3, 0x47, 0xff}
	colBG        = color.NRGBA{0x0e, 0x17, 0x26, 0xff}
	colLabel     = color.NRGBA{0xe6, 0xed, 0xf7, 0xff}
	colNodeOther = color.NRGBA{0x9f, 0xb0, 0xc8, 0xff}
)

const (
	maxScale   = 400 // pixel per unità di layout
	minScale   = 2
	fitMaxZoom = 90 // all'adattamento: pochi nodi non diventano giganti
	labelScale = 38 // sotto questa scala le etichette si sovrapporrebbero
)

// MapView disegna il grafo della rete con zoom, trascinamento e selezione.
type MapView struct {
	widget.BaseWidget

	nodes []store.MapNode
	edges []store.MapEdge
	src   []int // per arco: indici dei nodi, -1 se l'estremo manca
	dst   []int
	pos   []graphlayout.Point
	byID  map[string]int

	scale    float32
	off      fyne.Position // posizione a schermo dell'origine del layout
	fitted   bool
	selected int

	// OnSelect è chiamata con l'indice del nodo scelto, o -1.
	OnSelect func(i int)
	// OnOpen è chiamata al doppio clic su un nodo.
	OnOpen func(id string)
}

var (
	_ fyne.Draggable      = (*MapView)(nil)
	_ fyne.Scrollable     = (*MapView)(nil)
	_ fyne.Tappable       = (*MapView)(nil)
	_ fyne.DoubleTappable = (*MapView)(nil)
)

// NewMapView crea una mappa vuota.
func NewMapView() *MapView {
	m := &MapView{scale: 40, selected: -1, byID: map[string]int{}}
	m.ExtendBaseWidget(m)
	return m
}

// SetGraph sostituisce il grafo e ricalcola la disposizione.
func (m *MapView) SetGraph(g *store.MapGraph, layout string) {
	m.nodes, m.edges = nil, nil
	if g != nil {
		m.nodes, m.edges = g.Nodes, g.Edges
	}
	m.byID = make(map[string]int, len(m.nodes))
	for i, n := range m.nodes {
		m.byID[n.ID] = i
	}
	m.src = make([]int, len(m.edges))
	m.dst = make([]int, len(m.edges))
	for i, e := range m.edges {
		m.src[i], m.dst[i] = m.index(e.Source), m.index(e.Target)
	}
	m.selected = -1
	m.Relayout(layout)
}

func (m *MapView) index(id string) int {
	if i, ok := m.byID[id]; ok {
		return i
	}
	return -1
}

// Relayout ricalcola la disposizione con l'algoritmo scelto e adatta la vista.
func (m *MapView) Relayout(layout string) {
	switch layout {
	case LayoutConcentric:
		groups := make([]int, len(m.nodes))
		for i, n := range m.nodes {
			r, ok := kindRank[n.Kind]
			if !ok {
				r = len(kindRank)
			}
			groups[i] = r
		}
		m.pos = graphlayout.Concentric(groups)
	case LayoutGrid:
		m.pos = graphlayout.Grid(len(m.nodes))
	default:
		var es []graphlayout.Edge
		for i := range m.edges {
			if m.src[i] >= 0 && m.dst[i] >= 0 {
				es = append(es, graphlayout.Edge{A: m.src[i], B: m.dst[i]})
			}
		}
		m.pos = graphlayout.Force(len(m.nodes), es)
	}
	m.fitted = false
	m.Fit()
}

// Fit adatta la vista a tutto il grafo.
func (m *MapView) Fit() {
	size := m.Size()
	if size.Width < 10 || size.Height < 10 {
		// Non ancora disposta: si adatterà alla prima Resize.
		m.fitted = false
		m.Refresh()
		return
	}
	m.fitted = true
	if len(m.pos) == 0 {
		m.scale, m.off = 40, fyne.NewPos(size.Width/2, size.Height/2)
		m.Refresh()
		return
	}
	minX, minY, maxX, maxY := bounds(m.pos)
	const margin = 40
	w := float32(maxX-minX) + 0.0001
	h := float32(maxY-minY) + 0.0001
	sx := (size.Width - 2*margin) / w
	sy := (size.Height - 2*margin) / h
	s := float32(math.Min(float64(sx), float64(sy)))
	s = clamp32(s, minScale, fitMaxZoom)
	m.scale = s
	cx, cy := float32(minX+maxX)/2, float32(minY+maxY)/2
	m.off = fyne.NewPos(size.Width/2-cx*s, size.Height/2-cy*s)
	m.Refresh()
}

// Resize adatta la vista la prima volta che la mappa riceve una dimensione.
func (m *MapView) Resize(s fyne.Size) {
	m.BaseWidget.Resize(s)
	if !m.fitted {
		m.Fit()
	}
}

// Select sceglie un nodo per indice e lo porta al centro se richiesto.
func (m *MapView) Select(i int, center bool) {
	if i < -1 || i >= len(m.nodes) {
		i = -1
	}
	m.selected = i
	if center && i >= 0 {
		size := m.Size()
		p := m.pos[i]
		m.off = fyne.NewPos(size.Width/2-float32(p.X)*m.scale, size.Height/2-float32(p.Y)*m.scale)
	}
	m.Refresh()
	if m.OnSelect != nil {
		m.OnSelect(i)
	}
}

// Find cerca un nodo per nome o IP (prima uguale, poi contenuto) e lo seleziona.
func (m *MapView) Find(q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return false
	}
	best := -1
	for i, n := range m.nodes {
		l, ip := strings.ToLower(n.Label), strings.ToLower(n.IP)
		if l == q || ip == q {
			best = i
			break
		}
		if best < 0 && (strings.Contains(l, q) || strings.Contains(ip, q)) {
			best = i
		}
	}
	if best < 0 {
		return false
	}
	if m.scale < labelScale {
		m.scale = labelScale * 1.5
	}
	m.Select(best, true)
	return true
}

// Node restituisce il nodo i.
func (m *MapView) Node(i int) (store.MapNode, bool) {
	if i < 0 || i >= len(m.nodes) {
		return store.MapNode{}, false
	}
	return m.nodes[i], true
}

// Neighbors elenca gli archi del nodo i: nodo vicino ed etichetta.
func (m *MapView) Neighbors(i int) []Neighbor {
	var out []Neighbor
	for k := range m.edges {
		var o int
		switch i {
		case m.src[k]:
			o = m.dst[k]
		case m.dst[k]:
			o = m.src[k]
		default:
			continue
		}
		if o < 0 {
			continue
		}
		out = append(out, Neighbor{Node: m.nodes[o], Kind: m.edges[k].Kind, Label: m.edges[k].Label})
	}
	return out
}

// Neighbor è un collegamento visto da un nodo.
type Neighbor struct {
	Node  store.MapNode
	Kind  string
	Label string
}

// Len restituisce il numero di nodi.
func (m *MapView) Len() int { return len(m.nodes) }

// Scale restituisce i pixel per unità di layout (per i test).
func (m *MapView) Scale() float32 { return m.scale }

// screen converte una posizione del layout in coordinate del widget.
func (m *MapView) screen(p graphlayout.Point) fyne.Position {
	return fyne.NewPos(m.off.X+float32(p.X)*m.scale, m.off.Y+float32(p.Y)*m.scale)
}

func (m *MapView) radius() float32 { return clamp32(m.scale*0.22, 3, 16) }

// hit restituisce il nodo sotto il punto, o -1.
func (m *MapView) hit(p fyne.Position) int {
	r := m.radius() + 4
	best, bestD := -1, r*r
	for i := range m.pos {
		s := m.screen(m.pos[i])
		dx, dy := s.X-p.X, s.Y-p.Y
		if d := dx*dx + dy*dy; d <= bestD {
			best, bestD = i, d
		}
	}
	return best
}

// Dragged sposta la vista.
func (m *MapView) Dragged(e *fyne.DragEvent) {
	m.off = m.off.Add(e.Dragged)
	m.Refresh()
}

// DragEnd implementa fyne.Draggable.
func (m *MapView) DragEnd() {}

// Scrolled ingrandisce o riduce attorno al puntatore.
func (m *MapView) Scrolled(e *fyne.ScrollEvent) {
	dy := e.Scrolled.DY
	if dy == 0 {
		return
	}
	f := 1 + clamp32(dy/120, -0.5, 0.5)
	m.ZoomAt(e.Position, f)
}

// ZoomAt cambia la scala di f mantenendo fermo il punto p.
func (m *MapView) ZoomAt(p fyne.Position, f float32) {
	ns := clamp32(m.scale*f, minScale, maxScale)
	if ns == m.scale {
		return
	}
	k := ns / m.scale
	m.off = fyne.NewPos(p.X-(p.X-m.off.X)*k, p.Y-(p.Y-m.off.Y)*k)
	m.scale = ns
	m.Refresh()
}

// Tapped seleziona il nodo sotto il puntatore (o toglie la selezione).
func (m *MapView) Tapped(e *fyne.PointEvent) { m.Select(m.hit(e.Position), false) }

// DoubleTapped apre la scheda del nodo.
func (m *MapView) DoubleTapped(e *fyne.PointEvent) {
	i := m.hit(e.Position)
	if i >= 0 && m.OnOpen != nil {
		m.OnOpen(m.nodes[i].ID)
	}
}

// CreateRenderer implementa fyne.Widget.
func (m *MapView) CreateRenderer() fyne.WidgetRenderer {
	bg := canvas.NewRectangle(colBG)
	r := &mapRenderer{m: m, bg: bg}
	r.Refresh()
	return r
}

type mapRenderer struct {
	m       *MapView
	bg      *canvas.Rectangle
	lines   []*canvas.Line
	circles []*canvas.Circle
	texts   []*canvas.Text
	plates  []*canvas.Rectangle // sfondo delle etichette, sopra gli archi
	// labelCount è il numero di etichette disegnate (per i test).
	labelCount int
	objects    []fyne.CanvasObject
	empty      *canvas.Text
}

func (r *mapRenderer) Destroy()                     {}
func (r *mapRenderer) Layout(fyne.Size)             { r.Refresh() }
func (r *mapRenderer) MinSize() fyne.Size           { return fyne.NewSize(200, 150) }
func (r *mapRenderer) Objects() []fyne.CanvasObject { return r.objects }

func (r *mapRenderer) line(i int) *canvas.Line {
	for len(r.lines) <= i {
		r.lines = append(r.lines, canvas.NewLine(colEdgeL2))
	}
	return r.lines[i]
}

func (r *mapRenderer) circle(i int) *canvas.Circle {
	for len(r.circles) <= i {
		r.circles = append(r.circles, canvas.NewCircle(colNodeOther))
	}
	return r.circles[i]
}

func (r *mapRenderer) plate(i int) *canvas.Rectangle {
	for len(r.plates) <= i {
		p := canvas.NewRectangle(color.NRGBA{colBG.R, colBG.G, colBG.B, 0xd0})
		p.CornerRadius = 3
		r.plates = append(r.plates, p)
	}
	return r.plates[i]
}

func (r *mapRenderer) text(i int) *canvas.Text {
	for len(r.texts) <= i {
		t := canvas.NewText("", colLabel)
		t.TextSize = 11
		t.Alignment = fyne.TextAlignCenter
		r.texts = append(r.texts, t)
	}
	return r.texts[i]
}

// Refresh ricostruisce gli oggetti visibili; quelli fuori vista non sono
// disegnati, così una mappa grande resta fluida.
func (r *mapRenderer) Refresh() {
	m := r.m
	size := m.Size()
	r.bg.Resize(size)
	r.bg.Move(fyne.NewPos(0, 0))
	objs := r.objects[:0]
	objs = append(objs, r.bg)
	if len(m.nodes) == 0 {
		if r.empty == nil {
			r.empty = canvas.NewText("Nessun nodo da mostrare", colLabel)
			r.empty.Alignment = fyne.TextAlignCenter
		}
		ms := r.empty.MinSize()
		r.empty.Move(fyne.NewPos((size.Width-ms.Width)/2, (size.Height-ms.Height)/2))
		r.empty.Resize(ms)
		r.objects = append(objs, r.empty)
		canvas.Refresh(m)
		return
	}
	pad := float32(60)
	inView := func(p fyne.Position) bool {
		return p.X >= -pad && p.Y >= -pad && p.X <= size.Width+pad && p.Y <= size.Height+pad
	}
	scr := make([]fyne.Position, len(m.pos))
	vis := make([]bool, len(m.pos))
	for i, p := range m.pos {
		scr[i] = m.screen(p)
		vis[i] = inView(scr[i])
	}
	nl := 0
	for k, e := range m.edges {
		a, b := m.src[k], m.dst[k]
		if a < 0 || b < 0 || (!vis[a] && !vis[b] && !segmentCrosses(scr[a], scr[b], size)) {
			continue
		}
		l := r.line(nl)
		nl++
		sel := m.selected >= 0 && (a == m.selected || b == m.selected)
		switch {
		case sel:
			l.StrokeColor, l.StrokeWidth = colEdgeSel, 2.5
		case e.Kind == "hosted":
			l.StrokeColor, l.StrokeWidth = colEdgeHost, 1.5
		case e.Kind == "fdb":
			l.StrokeColor, l.StrokeWidth = colEdgeFDB, 1
		default:
			l.StrokeColor, l.StrokeWidth = colEdgeL2, 2
		}
		l.Position1, l.Position2 = scr[a], scr[b]
		l.Refresh()
		objs = append(objs, l)
	}
	rad := m.radius()
	showLabels := m.scale >= labelScale
	nc := 0
	type cand struct {
		i  int
		rr float32
	}
	var cands []cand
	for i, n := range m.nodes {
		if !vis[i] {
			continue
		}
		c := r.circle(nc)
		nc++
		fill, ok := kindColor[n.Kind]
		if !ok {
			fill = colNodeOther
		}
		c.FillColor = fill
		c.StrokeWidth, c.StrokeColor = 0, color.Transparent
		rr := rad
		if n.Kind == "netdev" || n.Kind == "hypervisor" {
			rr = rad * 1.35
		}
		switch {
		case i == m.selected:
			c.StrokeWidth, c.StrokeColor = 3, colSelect
		case n.Warnings > 0:
			c.StrokeWidth, c.StrokeColor = 3, colWarn
		case n.Status == "provisional":
			c.StrokeWidth, c.StrokeColor = 2, colProv
		}
		c.Move(fyne.NewPos(scr[i].X-rr, scr[i].Y-rr))
		c.Resize(fyne.NewSize(2*rr, 2*rr))
		c.Refresh()
		objs = append(objs, c)
		if showLabels || i == m.selected {
			cands = append(cands, cand{i, rr})
		}
	}
	// Etichette: prima il nodo scelto, poi apparati e hypervisor, poi il
	// resto; un'etichetta che ne coprirebbe un'altra già messa è saltata.
	prio := func(i int) int {
		switch {
		case i == m.selected:
			return 0
		case m.nodes[i].Kind == "netdev" || m.nodes[i].Kind == "hypervisor":
			return 1
		}
		return 2
	}
	sort.SliceStable(cands, func(x, y int) bool { return prio(cands[x].i) < prio(cands[y].i) })
	var placed labelGrid
	var labels []fyne.CanvasObject // disegnate dopo tutti i nodi
	nt := 0
	for _, cd := range cands {
		i := cd.i
		t := r.text(nt)
		t.Text = ellipsize(oneLine(m.nodes[i].Label), 28)
		t.TextStyle.Bold = i == m.selected
		ms := t.MinSize()
		tp := fyne.NewPos(scr[i].X-ms.Width/2, scr[i].Y+cd.rr+1)
		box := [4]float32{tp.X - 2, tp.Y, tp.X + ms.Width + 2, tp.Y + ms.Height}
		if i != m.selected && placed.overlaps(box) {
			continue
		}
		placed.add(box)
		nt++
		t.Move(tp)
		t.Resize(ms)
		t.Refresh()
		bg := r.plate(nt - 1)
		bg.Move(tp.Subtract(fyne.NewPos(2, 0)))
		bg.Resize(ms.Add(fyne.NewSize(4, 0)))
		bg.Refresh()
		labels = append(labels, bg, t)
	}
	r.labelCount = nt
	r.objects = append(objs, labels...)
	canvas.Refresh(m)
}

// segmentCrosses dice se un arco con entrambi gli estremi fuori vista
// attraversa comunque l'area visibile (test sul rettangolo che lo contiene).
func segmentCrosses(a, b fyne.Position, s fyne.Size) bool {
	minX, maxX := math.Min(float64(a.X), float64(b.X)), math.Max(float64(a.X), float64(b.X))
	minY, maxY := math.Min(float64(a.Y), float64(b.Y)), math.Max(float64(a.Y), float64(b.Y))
	return maxX >= 0 && minX <= float64(s.Width) && maxY >= 0 && minY <= float64(s.Height)
}

// labelGrid trova in fretta le sovrapposizioni fra rettangoli di etichette.
type labelGrid struct {
	cells map[[2]int][][4]float32
}

const labelCell = 64

func (g *labelGrid) keys(b [4]float32, f func(k [2]int) bool) bool {
	for x := int(math.Floor(float64(b[0] / labelCell))); x <= int(math.Floor(float64(b[2]/labelCell))); x++ {
		for y := int(math.Floor(float64(b[1] / labelCell))); y <= int(math.Floor(float64(b[3]/labelCell))); y++ {
			if f([2]int{x, y}) {
				return true
			}
		}
	}
	return false
}

func (g *labelGrid) overlaps(b [4]float32) bool {
	if g.cells == nil {
		return false
	}
	return g.keys(b, func(k [2]int) bool {
		for _, o := range g.cells[k] {
			if b[0] < o[2] && o[0] < b[2] && b[1] < o[3] && o[1] < b[3] {
				return true
			}
		}
		return false
	})
}

func (g *labelGrid) add(b [4]float32) {
	if g.cells == nil {
		g.cells = map[[2]int][][4]float32{}
	}
	g.keys(b, func(k [2]int) bool {
		g.cells[k] = append(g.cells[k], b)
		return false
	})
}

func bounds(p []graphlayout.Point) (minX, minY, maxX, maxY float64) {
	minX, minY = math.Inf(1), math.Inf(1)
	maxX, maxY = math.Inf(-1), math.Inf(-1)
	for _, q := range p {
		minX, minY = math.Min(minX, q.X), math.Min(minY, q.Y)
		maxX, maxY = math.Max(maxX, q.X), math.Max(maxY, q.Y)
	}
	return
}

func clamp32(v, lo, hi float32) float32 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ellipsize accorcia s a n caratteri (rune, non byte).
func ellipsize(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
