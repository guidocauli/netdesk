package graphlayout

import (
	"math"
	"reflect"
	"testing"
	"time"
)

func finite(t *testing.T, pts []Point) {
	t.Helper()
	for i, p := range pts {
		if math.IsNaN(p.X) || math.IsNaN(p.Y) || math.IsInf(p.X, 0) || math.IsInf(p.Y, 0) {
			t.Fatalf("nodo %d: coordinate non finite %v", i, p)
		}
	}
}

func minDist(pts []Point) float64 {
	m := math.Inf(1)
	for i := range pts {
		for j := i + 1; j < len(pts); j++ {
			m = math.Min(m, math.Hypot(pts[i].X-pts[j].X, pts[i].Y-pts[j].Y))
		}
	}
	return m
}

func dist(a, b Point) float64 { return math.Hypot(a.X-b.X, a.Y-b.Y) }

// star costruisce s switch in catena con h host ciascuno.
func star(s, h int) (int, []Edge) {
	var e []Edge
	n := s
	for i := 0; i < s; i++ {
		if i > 0 {
			e = append(e, Edge{i - 1, i})
		}
		for j := 0; j < h; j++ {
			e = append(e, Edge{i, n})
			n++
		}
	}
	return n, e
}

func TestForceEmptyAndTiny(t *testing.T) {
	if len(Force(0, nil)) != 0 {
		t.Fatal("grafo vuoto")
	}
	p := Force(1, nil)
	finite(t, p)
	p = Force(2, []Edge{{0, 1}})
	finite(t, p)
	if d := dist(p[0], p[1]); d < 0.5 {
		t.Errorf("due nodi troppo vicini: %v", d)
	}
	// Archi non validi e autoanelli ignorati, senza panico.
	p = Force(3, []Edge{{0, 0}, {-1, 2}, {1, 9}, {0, 1}, {0, 1}})
	finite(t, p)
}

func TestForceDeterministic(t *testing.T) {
	n, e := star(5, 10)
	a, b := Force(n, e), Force(n, e)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("la disposizione cambia a parità di dati")
	}
}

func TestForceQuality(t *testing.T) {
	n, e := star(6, 12)
	p := Force(n, e)
	finite(t, p)
	if d := minDist(p); d < 0.25 {
		t.Errorf("nodi sovrapposti: distanza minima %.3f", d)
	}
	// Ogni host deve stare più vicino al proprio switch che alla media degli altri switch.
	far := 0
	for _, ed := range e {
		if ed.A < 6 && ed.B >= 6 {
			own := dist(p[ed.A], p[ed.B])
			for s := 0; s < 6; s++ {
				if s != ed.A && dist(p[s], p[ed.B]) < own {
					far++
					break
				}
			}
		}
	}
	if far > n/10 {
		t.Errorf("%d host su %d più vicini a un altro switch che al proprio", far, n-6)
	}
}

func TestForceComponentsDoNotOverlap(t *testing.T) {
	// Due stelle scollegate e 10 nodi isolati.
	n1, e1 := star(1, 15)
	n2, e2 := star(1, 15)
	var e []Edge
	e = append(e, e1...)
	for _, x := range e2 {
		e = append(e, Edge{x.A + n1, x.B + n1})
	}
	n := n1 + n2 + 10
	p := Force(n, e)
	finite(t, p)
	box := func(lo, hi int) (minX, minY, maxX, maxY float64) {
		minX, minY, maxX, maxY = math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
		for i := lo; i < hi; i++ {
			minX, minY = math.Min(minX, p[i].X), math.Min(minY, p[i].Y)
			maxX, maxY = math.Max(maxX, p[i].X), math.Max(maxY, p[i].Y)
		}
		return
	}
	ax0, ay0, ax1, ay1 := box(0, n1)
	bx0, by0, bx1, by1 := box(n1, n1+n2)
	if ax0 < bx1 && bx0 < ax1 && ay0 < by1 && by0 < ay1 {
		t.Errorf("componenti sovrapposti: %v-%v e %v-%v", [2]float64{ax0, ay0}, [2]float64{ax1, ay1}, [2]float64{bx0, by0}, [2]float64{bx1, by1})
	}
	// Tutto entro un'area ragionevole: niente nodi isolati a distanza infinita.
	x0, y0, x1, y1 := box(0, n)
	if x1-x0 > 60 || y1-y0 > 60 {
		t.Errorf("disposizione troppo sparsa: %.1f x %.1f", x1-x0, y1-y0)
	}
	if d := minDist(p); d < 0.25 {
		t.Errorf("nodi sovrapposti: %.3f", d)
	}
}

func TestForceLarge(t *testing.T) {
	// Il limite della mappa è 2000 nodi.
	n, e := star(40, 49)
	start := time.Now()
	p := Force(n, e)
	el := time.Since(start)
	finite(t, p)
	if n < 2000 || el > 5*time.Second {
		t.Errorf("%d nodi in %v", n, el)
	}
	t.Logf("%d nodi, %d archi in %v", n, len(e), el)
}

func TestConcentric(t *testing.T) {
	g := []int{0, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2}
	p := Concentric(g)
	finite(t, p)
	if d := minDist(p); d < 0.99 {
		t.Errorf("anelli troppo stretti: %.3f", d)
	}
	if dist(p[0], Point{}) > 1e-9 {
		t.Error("il nodo singolo del gruppo 0 deve stare al centro")
	}
	// Gruppo iniziale con due soli nodi: prima finivano a distanza < 1.
	p = Concentric([]int{0, 0, 1})
	if d := minDist(p); d < 0.99 {
		t.Errorf("due nodi al centro: %.3f", d)
	}
	if len(Concentric(nil)) != 0 {
		t.Error("vuoto")
	}
}

func TestGrid(t *testing.T) {
	p := Grid(10)
	if minDist(p) < 1 || len(p) != 10 {
		t.Error("griglia")
	}
}
