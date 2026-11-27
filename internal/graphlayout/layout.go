// Package graphlayout calcola la disposizione dei nodi della mappa di rete
// per la GUI nativa. Le coordinate sono astratte: 1 è la distanza ideale fra
// due nodi collegati; chi disegna le scala.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package graphlayout

import (
	"math"
	"sort"
)

// Point è una posizione nel piano.
type Point struct{ X, Y float64 }

// Edge collega due nodi per indice.
type Edge struct{ A, B int }

// Force dispone n nodi con l'algoritmo di Fruchterman-Reingold. La
// repulsione è calcolata solo fra nodi vicini (griglia spaziale), quindi il
// costo cresce circa linearmente. I componenti scollegati sono disposti a
// parte e poi affiancati, così un nodo isolato non vola lontano. Il
// risultato è deterministico.
func Force(n int, edges []Edge) []Point {
	out := make([]Point, n)
	if n == 0 {
		return out
	}
	adj := make([][]int, n)
	for _, e := range edges {
		if e.A < 0 || e.B < 0 || e.A >= n || e.B >= n || e.A == e.B {
			continue
		}
		adj[e.A] = append(adj[e.A], e.B)
		adj[e.B] = append(adj[e.B], e.A)
	}
	var comps [][]int
	var singles []int
	seen := make([]bool, n)
	for i := 0; i < n; i++ {
		if seen[i] {
			continue
		}
		var c []int
		stack := []int{i}
		seen[i] = true
		for len(stack) > 0 {
			v := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			c = append(c, v)
			for _, w := range adj[v] {
				if !seen[w] {
					seen[w] = true
					stack = append(stack, w)
				}
			}
		}
		if len(c) == 1 {
			singles = append(singles, i)
			continue
		}
		sort.Ints(c)
		comps = append(comps, c)
	}
	sort.SliceStable(comps, func(i, j int) bool { return len(comps[i]) > len(comps[j]) })
	var blocks []block
	for _, c := range comps {
		blocks = append(blocks, newBlock(c, forceComponent(c, adj)))
	}
	if len(singles) > 0 {
		blocks = append(blocks, newBlock(singles, Grid(len(singles))))
	}
	pack(blocks, out)
	return out
}

// forceComponent dispone un componente connesso.
func forceComponent(nodes []int, adj [][]int) []Point {
	m := len(nodes)
	local := make(map[int]int, m)
	for i, v := range nodes {
		local[v] = i
	}
	ladj := make([][]int, m)
	for i, v := range nodes {
		for _, w := range adj[v] {
			ladj[i] = append(ladj[i], local[w])
		}
	}
	// Partenza a spirale di Fermat ordinata per grado: i nodi centrali (switch)
	// partono al centro e il risultato non dipende dal caso.
	order := make([]int, m)
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return len(ladj[order[a]]) > len(ladj[order[b]]) })
	pos := make([]Point, m)
	golden := math.Pi * (3 - math.Sqrt(5))
	for rank, i := range order {
		r := 0.8 * math.Sqrt(float64(rank)+0.5)
		th := float64(rank) * golden
		pos[i] = Point{r * math.Cos(th), r * math.Sin(th)}
	}
	if m <= 2 {
		if m == 2 {
			pos[0], pos[1] = Point{0, 0}, Point{1, 0}
		}
		return pos
	}
	const k = 1.0
	iters := 300
	if m > 300 {
		iters = max(80, 90000/m)
	}
	cell := 3 * k
	temp := math.Sqrt(float64(m)) * 0.5
	cool := temp / float64(iters+1)
	disp := make([]Point, m)
	grid := map[[2]int][]int{}
	for it := 0; it < iters; it++ {
		clear(grid)
		for i, p := range pos {
			key := [2]int{int(math.Floor(p.X / cell)), int(math.Floor(p.Y / cell))}
			grid[key] = append(grid[key], i)
		}
		for i := range disp {
			disp[i] = Point{}
		}
		for i, p := range pos {
			cx, cy := int(math.Floor(p.X/cell)), int(math.Floor(p.Y/cell))
			for dx := -1; dx <= 1; dx++ {
				for dy := -1; dy <= 1; dy++ {
					for _, j := range grid[[2]int{cx + dx, cy + dy}] {
						if j == i {
							continue
						}
						ddx, ddy := p.X-pos[j].X, p.Y-pos[j].Y
						d2 := ddx*ddx + ddy*ddy
						if d2 < 1e-9 {
							// Nodi sovrapposti: separazione deterministica.
							ang := float64(i*7919+j) * 0.618
							ddx, ddy, d2 = math.Cos(ang)*0.01, math.Sin(ang)*0.01, 1e-4
						}
						if d2 > cell*cell {
							continue
						}
						f := k * k / d2 // = (k²/d)/d per la direzione
						disp[i].X += ddx * f
						disp[i].Y += ddy * f
					}
				}
			}
		}
		for i := range ladj {
			for _, j := range ladj[i] {
				if j < i {
					continue
				}
				ddx, ddy := pos[i].X-pos[j].X, pos[i].Y-pos[j].Y
				d := math.Hypot(ddx, ddy)
				if d < 1e-9 {
					continue
				}
				f := d / k // = (d²/k)/d
				disp[i].X -= ddx * f
				disp[i].Y -= ddy * f
				disp[j].X += ddx * f
				disp[j].Y += ddy * f
			}
		}
		// Debole gravità verso il centro: tiene compatti i rami lunghi.
		for i := range pos {
			disp[i].X -= pos[i].X * 0.02
			disp[i].Y -= pos[i].Y * 0.02
		}
		for i := range pos {
			d := math.Hypot(disp[i].X, disp[i].Y)
			if d < 1e-12 {
				continue
			}
			step := math.Min(d, temp)
			pos[i].X += disp[i].X / d * step
			pos[i].Y += disp[i].Y / d * step
		}
		temp = math.Max(temp-cool, 0.02)
	}
	return pos
}

// Grid dispone n nodi in una griglia quasi quadrata, a passo 1.
func Grid(n int) []Point {
	out := make([]Point, n)
	cols := int(math.Ceil(math.Sqrt(float64(n))))
	if cols == 0 {
		return out
	}
	for i := range out {
		out[i] = Point{float64(i % cols), float64(i / cols)}
	}
	return out
}

// Concentric dispone i nodi su anelli per gruppo (0 al centro). Ogni anello
// è abbastanza largo da tenere i nodi a distanza almeno 1.
func Concentric(groups []int) []Point {
	out := make([]Point, len(groups))
	byGroup := map[int][]int{}
	var keys []int
	for i, g := range groups {
		if _, ok := byGroup[g]; !ok {
			keys = append(keys, g)
		}
		byGroup[g] = append(byGroup[g], i)
	}
	sort.Ints(keys)
	r := 0.0
	for gi, g := range keys {
		nodes := byGroup[g]
		// Raggio minimo perché la corda fra due vicini sull'anello sia almeno 1.
		need := 0.0
		if len(nodes) > 1 {
			need = 1 / (2 * math.Sin(math.Pi/float64(len(nodes))))
		}
		if gi == 0 && len(nodes) == 1 {
			out[nodes[0]] = Point{}
			r = 1
			continue
		}
		if gi > 0 {
			r += 2
		}
		r = math.Max(r, need)
		if r == 0 {
			r = 1
		}
		for j, v := range nodes {
			th := 2 * math.Pi * float64(j) / float64(len(nodes))
			out[v] = Point{r * math.Cos(th), r * math.Sin(th)}
		}
	}
	return out
}

// block è un componente già disposto, da affiancare agli altri.
type block struct {
	nodes []int
	pos   []Point
	w, h  float64
}

func newBlock(nodes []int, pos []Point) block {
	minX, minY := math.Inf(1), math.Inf(1)
	maxX, maxY := math.Inf(-1), math.Inf(-1)
	for _, p := range pos {
		minX, minY = math.Min(minX, p.X), math.Min(minY, p.Y)
		maxX, maxY = math.Max(maxX, p.X), math.Max(maxY, p.Y)
	}
	for i := range pos {
		pos[i].X -= minX
		pos[i].Y -= minY
	}
	return block{nodes: nodes, pos: pos, w: maxX - minX, h: maxY - minY}
}

// pack affianca i blocchi per righe, puntando a un insieme quasi quadrato.
func pack(blocks []block, out []Point) {
	const gap = 2.0
	area := 0.0
	for _, b := range blocks {
		area += (b.w + gap) * (b.h + gap)
	}
	rowMax := math.Max(math.Sqrt(area)*1.2, 1)
	x, y, rowH := 0.0, 0.0, 0.0
	for _, b := range blocks {
		if x > 0 && x+b.w > rowMax {
			x, y, rowH = 0, y+rowH+gap, 0
		}
		for i, v := range b.nodes {
			out[v] = Point{x + b.pos[i].X, y + b.pos[i].Y}
		}
		x += b.w + gap
		rowH = math.Max(rowH, b.h)
	}
}
