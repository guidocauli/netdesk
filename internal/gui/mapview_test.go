package gui

import (
	"fmt"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/test"

	"netdesk/internal/store"
)

func graph(n int) *store.MapGraph {
	g := &store.MapGraph{}
	for i := 0; i < n; i++ {
		kind := "vm"
		if i == 0 {
			kind = "netdev"
		}
		g.Nodes = append(g.Nodes, store.MapNode{ID: fmt.Sprintf("id%d", i), Label: fmt.Sprintf("host%02d", i), Kind: kind,
			Status: "active", IP: fmt.Sprintf("10.0.0.%d", i+1)})
		if i > 0 {
			g.Edges = append(g.Edges, store.MapEdge{ID: fmt.Sprintf("e%d", i), Source: "id0", Target: fmt.Sprintf("id%d", i), Kind: "l2", Label: fmt.Sprintf("Gi0/%d", i)})
		}
	}
	return g
}

func mapWindow(t *testing.T, m *MapView) fyne.Window {
	t.Helper()
	test.NewTempApp(t)
	w := test.NewTempWindow(t, m)
	w.Resize(fyne.NewSize(800, 600))
	m.Resize(fyne.NewSize(800, 600))
	return w
}

func counts(m *MapView) (circles, lines, texts int) {
	r := test.WidgetRenderer(m)
	for _, o := range r.Objects() {
		switch o.(type) {
		case *canvas.Circle:
			circles++
		case *canvas.Line:
			lines++
		case *canvas.Text:
			texts++
		}
	}
	return
}

func TestMapViewBasics(t *testing.T) {
	m := NewMapView()
	mapWindow(t, m)
	var selected []int
	var opened []string
	m.OnSelect = func(i int) { selected = append(selected, i) }
	m.OnOpen = func(id string) { opened = append(opened, id) }

	// Vuota: nessun panico, messaggio al posto dei nodi.
	m.SetGraph(nil, LayoutForce)
	m.Fit()
	test.TapAt(m, fyne.NewPos(400, 300))
	if c, _, _ := counts(m); c != 0 {
		t.Errorf("mappa vuota con %d nodi disegnati", c)
	}

	g := graph(12)
	// Un arco verso un nodo che non c'è (troncamento) non deve rompere nulla.
	g.Edges = append(g.Edges, store.MapEdge{ID: "x", Source: "id1", Target: "assente", Kind: "l2"})
	m.SetGraph(g, LayoutForce)
	if c, l, _ := counts(m); c != 12 || l != 11 {
		t.Errorf("disegnati %d nodi e %d archi, attesi 12 e 11", c, l)
	}
	// Dopo l'adattamento tutti i nodi stanno nell'area visibile.
	for i := range m.pos {
		p := m.screen(m.pos[i])
		if p.X < 0 || p.Y < 0 || p.X > 800 || p.Y > 600 {
			t.Errorf("nodo %d fuori vista dopo Adatta: %v", i, p)
		}
	}
	if m.Scale() > fitMaxZoom {
		t.Errorf("adattamento troppo ingrandito: %v", m.Scale())
	}
	// Clic esattamente su un nodo: lo seleziona; clic nel vuoto: deseleziona.
	target := 5
	p := m.screen(m.pos[target])
	test.TapAt(m, p)
	if len(selected) == 0 || selected[len(selected)-1] != target {
		t.Errorf("clic sul nodo %d: selezionato %v", target, selected)
	}
	test.TapAt(m, fyne.NewPos(-500, -500))
	if selected[len(selected)-1] != -1 {
		t.Error("clic nel vuoto non toglie la selezione")
	}
	m.DoubleTapped(&fyne.PointEvent{Position: p})
	if len(opened) != 1 || opened[0] != "id5" {
		t.Errorf("doppio clic: %v", opened)
	}
	m.DoubleTapped(&fyne.PointEvent{Position: fyne.NewPos(-500, -500)})
	if len(opened) != 1 {
		t.Error("doppio clic nel vuoto ha aperto qualcosa")
	}
	// Vicini con le etichette delle porte.
	nb := m.Neighbors(0)
	if len(nb) != 11 || nb[0].Label == "" {
		t.Errorf("vicini dello switch: %d", len(nb))
	}
	if len(m.Neighbors(1)) != 1 {
		t.Errorf("vicini di host01 (l'arco verso il nodo assente va ignorato): %v", m.Neighbors(1))
	}
	// Ricerca per nome e per IP.
	if !m.Find("HOST07") || m.selected != 7 {
		t.Errorf("ricerca per nome: %d", m.selected)
	}
	if !m.Find("10.0.0.3") || m.selected != 2 {
		t.Errorf("ricerca per IP: %d", m.selected)
	}
	if m.Find("inesistente") || m.Find("  ") {
		t.Error("ricerca di un nome assente riuscita")
	}
	// Il nodo trovato è al centro.
	c := m.screen(m.pos[2])
	if d := c.Subtract(fyne.NewPos(400, 300)); d.X*d.X+d.Y*d.Y > 1 {
		t.Errorf("nodo trovato non centrato: %v", c)
	}
}

func TestMapViewZoomAndPan(t *testing.T) {
	m := NewMapView()
	mapWindow(t, m)
	m.SetGraph(graph(30), LayoutForce)
	// Lo zoom tiene fermo il punto sotto il puntatore.
	anchor := m.screen(m.pos[3])
	m.ZoomAt(anchor, 1.5)
	if d := m.screen(m.pos[3]).Subtract(anchor); d.X*d.X+d.Y*d.Y > 0.01 {
		t.Errorf("lo zoom sposta il punto sotto il puntatore: %v", d)
	}
	for i := 0; i < 100; i++ {
		m.Scrolled(&fyne.ScrollEvent{PointEvent: fyne.PointEvent{Position: anchor}, Scrolled: fyne.Delta{DY: 10000}})
	}
	if m.Scale() != maxScale {
		t.Errorf("zoom massimo: %v", m.Scale())
	}
	for i := 0; i < 200; i++ {
		m.Scrolled(&fyne.ScrollEvent{PointEvent: fyne.PointEvent{Position: anchor}, Scrolled: fyne.Delta{DY: -10000}})
	}
	if m.Scale() != minScale {
		t.Errorf("zoom minimo: %v", m.Scale())
	}
	m.Scrolled(&fyne.ScrollEvent{Scrolled: fyne.Delta{DX: 5}}) // scorrimento orizzontale: ignorato
	m.Fit()
	// Etichette solo quando c'è spazio; quella del nodo scelto sempre.
	m.scale = labelScale - 1
	m.Select(4, false)
	if _, _, tx := counts(m); tx != 1 {
		t.Errorf("a scala piccola attese 1 etichetta, %d", tx)
	}
	// Trascinata lontano: nulla da disegnare oltre lo sfondo.
	m.Dragged(&fyne.DragEvent{Dragged: fyne.Delta{DX: 1e6, DY: 1e6}})
	if c, l, _ := counts(m); c != 0 || l != 0 {
		t.Errorf("fuori vista disegnati %d nodi e %d archi", c, l)
	}
	m.DragEnd()
	m.Fit()
	if c, _, _ := counts(m); c != 30 {
		t.Errorf("dopo Adatta: %d nodi", c)
	}
	// Un arco lungo che attraversa la vista con gli estremi fuori resta visibile.
	if !segmentCrosses(fyne.NewPos(-100, 300), fyne.NewPos(900, 300), fyne.NewSize(800, 600)) {
		t.Error("arco che attraversa la vista scartato")
	}
	if segmentCrosses(fyne.NewPos(-100, -100), fyne.NewPos(-50, -20), fyne.NewSize(800, 600)) {
		t.Error("arco tutto fuori considerato visibile")
	}
}

func TestMapViewLayouts(t *testing.T) {
	m := NewMapView()
	mapWindow(t, m)
	m.SetGraph(graph(40), LayoutForce)
	for _, l := range []string{LayoutConcentric, LayoutGrid, LayoutForce, "sconosciuto"} {
		m.Relayout(l)
		if len(m.pos) != 40 {
			t.Fatalf("%s: %d posizioni", l, len(m.pos))
		}
	}
	m.Relayout(LayoutConcentric)
	// Lo switch (gruppo 0, unico) sta al centro.
	if m.pos[0].X != 0 || m.pos[0].Y != 0 {
		t.Errorf("anelli: switch in %v", m.pos[0])
	}
	// Selezione fuori intervallo: nessun panico, nessuna selezione.
	m.Select(999, true)
	if m.selected != -1 {
		t.Error("selezione fuori intervallo accettata")
	}
	if _, ok := m.Node(-1); ok {
		t.Error("Node(-1)")
	}
	// Prima che la mappa abbia una dimensione l'adattamento è rinviato.
	m2 := NewMapView()
	m2.SetGraph(graph(5), LayoutForce)
	if m2.fitted {
		t.Error("adattata senza dimensione")
	}
	m2.Resize(fyne.NewSize(400, 300))
	if !m2.fitted {
		t.Error("non adattata alla prima dimensione")
	}
}

func TestMapLargeGraphRenders(t *testing.T) {
	m := NewMapView()
	mapWindow(t, m)
	g := graph(store.MaxMapNodes)
	m.SetGraph(g, LayoutForce)
	if c, _, _ := counts(m); c == 0 || c > store.MaxMapNodes {
		t.Errorf("grafo grande: %d nodi disegnati", c)
	}
}

func TestEllipsize(t *testing.T) {
	if got := ellipsize("àèìòùàèìòù", 5); got != "àèìò…" {
		t.Errorf("%q", got)
	}
	if ellipsize("abc", 5) != "abc" {
		t.Error("corto")
	}
}

func TestMapLabelsDoNotOverlap(t *testing.T) {
	m := NewMapView()
	mapWindow(t, m)
	m.SetGraph(graph(60), LayoutForce) // una stella fitta: le etichette si toccherebbero
	m.scale = labelScale * 1.2
	m.Select(30, true)
	r := test.WidgetRenderer(m).(*mapRenderer)
	var boxes [][4]float32
	sawSelected, sawSwitch := false, false
	for _, o := range r.Objects() {
		tx, ok := o.(*canvas.Text)
		if !ok {
			continue
		}
		p, s := tx.Position(), tx.Size()
		boxes = append(boxes, [4]float32{p.X, p.Y, p.X + s.Width, p.Y + s.Height})
		if tx.Text == "host30" {
			sawSelected = true
		}
		if tx.Text == "host00" {
			sawSwitch = true
		}
	}
	for i := range boxes {
		for j := i + 1; j < len(boxes); j++ {
			a, b := boxes[i], boxes[j]
			if a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3] {
				t.Fatalf("etichette sovrapposte: %v e %v", a, b)
			}
		}
	}
	if !sawSelected || !sawSwitch {
		t.Errorf("mancano le etichette prioritarie: scelto %v, switch %v", sawSelected, sawSwitch)
	}
	if r.labelCount == 0 || r.labelCount >= 60 {
		t.Errorf("etichette disegnate: %d", r.labelCount)
	}
}
