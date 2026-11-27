package gui

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// Column descrive una colonna di DataTable.
type Column struct {
	Title string
	Width float32
	// Get restituisce il testo della cella per la riga i della sorgente.
	Get func(i int) string
	// Key, se presente, è usata per l'ordinamento al posto di Get.
	Key func(i int) string
}

// DataTable è una tabella con intestazioni cliccabili per ordinare, un filtro
// testuale e l'esportazione CSV. Lavora su indici della sorgente: chi la usa
// tiene i dati e chiama SetLen quando cambiano.
type DataTable struct {
	cols     []Column
	n        int
	view     []int // indici della sorgente visibili, nell'ordine mostrato
	sortCol  int   // -1 = ordine della sorgente
	sortDesc bool
	filter   string

	Table  *widget.Table
	Filter *widget.Entry
	Count  *widget.Label
	// OnActivate è chiamata con l'indice della sorgente della riga scelta.
	OnActivate func(src int)

	selected int // indice nella vista, -1 = nessuno
}

// NewDataTable crea una tabella vuota.
func NewDataTable(cols []Column) *DataTable {
	d := &DataTable{cols: cols, sortCol: -1, selected: -1}
	d.Count = widget.NewLabel("")
	d.Filter = widget.NewEntry()
	d.Filter.SetPlaceHolder("Filtra…")
	d.Filter.OnChanged = func(s string) {
		d.filter = strings.ToLower(strings.TrimSpace(s))
		d.rebuild()
	}
	t := widget.NewTableWithHeaders(
		func() (int, int) { return len(d.view), len(d.cols) },
		func() fyne.CanvasObject {
			l := widget.NewLabel("")
			l.Truncation = fyne.TextTruncateEllipsis
			return l
		},
		func(id widget.TableCellID, o fyne.CanvasObject) {
			l := o.(*widget.Label)
			if id.Row < 0 || id.Row >= len(d.view) || id.Col < 0 || id.Col >= len(d.cols) {
				l.SetText("")
				return
			}
			l.SetText(oneLine(d.cols[id.Col].Get(d.view[id.Row])))
		})
	t.ShowHeaderColumn = false
	t.CreateHeader = func() fyne.CanvasObject { return widget.NewButton("", nil) }
	t.UpdateHeader = func(id widget.TableCellID, o fyne.CanvasObject) {
		b := o.(*widget.Button)
		if id.Col < 0 || id.Col >= len(d.cols) {
			b.SetText("")
			b.OnTapped = nil
			return
		}
		title := d.cols[id.Col].Title
		if id.Col == d.sortCol {
			if d.sortDesc {
				title += " ▼"
			} else {
				title += " ▲"
			}
		}
		b.SetText(title)
		col := id.Col
		b.OnTapped = func() { d.SortBy(col) }
	}
	t.OnSelected = func(id widget.TableCellID) {
		if id.Row < 0 || id.Row >= len(d.view) {
			return
		}
		d.selected = id.Row
		if d.OnActivate != nil {
			d.OnActivate(d.view[id.Row])
		}
	}
	for i, c := range cols {
		w := c.Width
		if w == 0 {
			w = 140
		}
		t.SetColumnWidth(i, w)
	}
	d.Table = t
	d.rebuild()
	return d
}

// Widget restituisce filtro, conteggio e tabella pronti da inserire.
func (d *DataTable) Widget(extra ...fyne.CanvasObject) fyne.CanvasObject {
	top := container.NewBorder(nil, nil, nil, container.NewHBox(append(extra, d.Count)...), d.Filter)
	return container.NewBorder(top, nil, nil, nil, d.Table)
}

// SetLen imposta il numero di righe della sorgente e ricalcola la vista.
func (d *DataTable) SetLen(n int) {
	d.n = n
	d.rebuild()
}

// SortBy ordina per colonna; un secondo clic inverte l'ordine.
func (d *DataTable) SortBy(col int) {
	if col < 0 || col >= len(d.cols) {
		return
	}
	if d.sortCol == col {
		d.sortDesc = !d.sortDesc
	} else {
		d.sortCol, d.sortDesc = col, false
	}
	d.rebuild()
}

// Visible restituisce gli indici della sorgente nell'ordine mostrato.
func (d *DataTable) Visible() []int { return append([]int(nil), d.view...) }

// Selected restituisce l'indice della sorgente della riga scelta, o -1.
func (d *DataTable) Selected() int {
	if d.selected < 0 || d.selected >= len(d.view) {
		return -1
	}
	return d.view[d.selected]
}

func (d *DataTable) rebuild() {
	d.view = d.view[:0]
	for i := 0; i < d.n; i++ {
		if d.filter == "" || d.matches(i) {
			d.view = append(d.view, i)
		}
	}
	if d.sortCol >= 0 {
		c := d.cols[d.sortCol]
		key := c.Key
		if key == nil {
			key = c.Get
		}
		keys := make(map[int]string, len(d.view))
		for _, i := range d.view {
			keys[i] = key(i)
		}
		sort.SliceStable(d.view, func(a, b int) bool {
			ka, kb := keys[d.view[a]], keys[d.view[b]]
			if d.sortDesc {
				return naturalLess(kb, ka)
			}
			return naturalLess(ka, kb)
		})
	}
	d.selected = -1
	if d.Table != nil {
		d.Table.UnselectAll()
		d.Table.Refresh()
	}
	switch {
	case d.n == 1 && len(d.view) == 1:
		d.Count.SetText("1 riga")
	case d.n == len(d.view):
		d.Count.SetText(fmt.Sprintf("%d righe", d.n))
	default:
		d.Count.SetText(fmt.Sprintf("%d di %d righe", len(d.view), d.n))
	}
}

func (d *DataTable) matches(i int) bool {
	for _, c := range d.cols {
		if strings.Contains(strings.ToLower(c.Get(i)), d.filter) {
			return true
		}
	}
	return false
}

// RowTSV restituisce la riga della sorgente come testo separato da tab.
func (d *DataTable) RowTSV(src int) string {
	parts := make([]string, len(d.cols))
	for j, c := range d.cols {
		parts[j] = oneLine(c.Get(src))
	}
	return strings.Join(parts, "\t")
}

// WriteCSV scrive le righe visibili, nell'ordine mostrato.
func (d *DataTable) WriteCSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	head := make([]string, len(d.cols))
	for j, c := range d.cols {
		head[j] = c.Title
	}
	if err := cw.Write(head); err != nil {
		return err
	}
	for _, i := range d.view {
		row := make([]string, len(d.cols))
		for j, c := range d.cols {
			row[j] = csvSafe(c.Get(i))
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// csvSafe neutralizza le celle che un foglio di calcolo eseguirebbe come
// formula (nomi DNS, LLDP e directory arrivano da fuori).
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		// Un numero negativo resta un numero.
		if s[0] == '-' {
			if _, err := strconv.ParseFloat(s, 64); err == nil {
				return s
			}
		}
		return "'" + s
	}
	return s
}

// oneLine rende una cella su una riga: un a capo in un nome ostile non
// deve rompere la tabella.
func oneLine(s string) string {
	if !strings.ContainsAny(s, "\r\n\t") {
		return s
	}
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\t", " ").Replace(s)
}

// naturalLess confronta in modo "naturale": indirizzi IP per valore, numeri
// per valore, il resto senza distinzione di maiuscole con le cifre per valore.
func naturalLess(a, b string) bool {
	if pa, ea := netip.ParseAddr(stripPrefix(a)); ea == nil {
		if pb, eb := netip.ParseAddr(stripPrefix(b)); eb == nil {
			if pa.Is4() != pb.Is4() {
				return pa.Is4()
			}
			return pa.Less(pb)
		}
	}
	la, lb := strings.ToLower(a), strings.ToLower(b)
	i, j := 0, 0
	for i < len(la) && j < len(lb) {
		ca, cb := la[i], lb[j]
		if isDigit(ca) && isDigit(cb) {
			si := i
			for i < len(la) && isDigit(la[i]) {
				i++
			}
			sj := j
			for j < len(lb) && isDigit(lb[j]) {
				j++
			}
			na := strings.TrimLeft(la[si:i], "0")
			nb := strings.TrimLeft(lb[sj:j], "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			continue
		}
		if ca != cb {
			return ca < cb
		}
		i++
		j++
	}
	return len(la)-i < len(lb)-j
}

func stripPrefix(s string) string {
	if k := strings.IndexByte(s, '/'); k > 0 {
		return s[:k]
	}
	return s
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
