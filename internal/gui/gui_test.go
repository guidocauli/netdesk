package gui

import (
	"bytes"
	"context"
	"encoding/csv"
	"net/http/httptest"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/api"
	"netdesk/internal/backend"
	"netdesk/internal/store"
	"netdesk/internal/testseed"
)

func TestNaturalLess(t *testing.T) {
	sorted := [][]string{
		{"10.0.0.9", "10.0.0.10", "10.0.1.1", "192.168.0.1", "2001:db8::1"},
		{"sw2", "sw10", "SW11", "sw100"},
		{"a", "a1", "b"},
		{"", "0", "1", "2", "10"},
		{"10.0.0.9/24", "10.0.0.10/24"},
		{"Gi0/2", "Gi0/10", "Gi1/1"},
	}
	for _, s := range sorted {
		for i := 0; i+1 < len(s); i++ {
			if !naturalLess(s[i], s[i+1]) || naturalLess(s[i+1], s[i]) {
				t.Errorf("ordine errato fra %q e %q", s[i], s[i+1])
			}
		}
	}
	if naturalLess("x", "x") {
		t.Error("un valore non precede sé stesso")
	}
}

func TestDataTable(t *testing.T) {
	test.NewTempApp(t)
	data := [][2]string{
		{"sw10", "10.0.0.10"}, {"sw2", "10.0.0.9"}, {"=HYPERLINK(\"http://x\")", "10.0.0.1"},
		{"riga\ncon a capo", "10.0.0.2"}, {"-5", "10.0.0.3"}, {"-cmd", "10.0.0.4"}, {"@SUM(A1)", "10.0.0.5"},
	}
	var activated []int
	d := NewDataTable([]Column{
		{Title: "Nome", Get: func(i int) string { return data[i][0] }},
		{Title: "IP", Get: func(i int) string { return data[i][1] }},
	})
	d.OnActivate = func(i int) { activated = append(activated, i) }
	d.SetLen(len(data))
	if d.Count.Text != "7 righe" {
		t.Errorf("conteggio: %q", d.Count.Text)
	}
	d.SortBy(1)
	if v := d.Visible(); data[v[0]][1] != "10.0.0.1" || data[v[len(v)-1]][1] != "10.0.0.10" {
		t.Errorf("ordinamento per IP: %v", v)
	}
	d.SortBy(1)
	if v := d.Visible(); data[v[0]][1] != "10.0.0.10" {
		t.Errorf("ordinamento inverso: %v", v)
	}
	d.Filter.SetText("SW")
	if len(d.Visible()) != 2 || d.Count.Text != "2 di 7 righe" {
		t.Errorf("filtro: %v %q", d.Visible(), d.Count.Text)
	}
	// La selezione si riferisce alla vista filtrata e ordinata.
	d.Table.Select(widget.TableCellID{Row: 0, Col: 0})
	if got := d.Selected(); data[got][0] != "sw10" || len(activated) != 1 || activated[0] != got {
		t.Errorf("selezione: %d %v", got, activated)
	}
	// Cambiare filtro azzera la selezione: niente riga sbagliata copiata.
	d.Filter.SetText("")
	if d.Selected() != -1 {
		t.Error("selezione sopravvissuta al cambio di filtro")
	}
	if got := d.RowTSV(3); strings.ContainsAny(got, "\n\r") || got != "riga con a capo\t10.0.0.2" {
		t.Errorf("TSV: %q", got)
	}
	var buf bytes.Buffer
	if err := d.WriteCSV(&buf); err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(recs) != 8 {
		t.Fatalf("CSV: %v %d", err, len(recs))
	}
	got := map[string]bool{}
	for _, r := range recs[1:] {
		got[r[0]] = true
	}
	for _, want := range []string{`'=HYPERLINK("http://x")`, "'-cmd", "'@SUM(A1)", "-5", "riga\ncon a capo"} {
		if !got[want] {
			t.Errorf("CSV: manca %q (%v)", want, got)
		}
	}
	// Celle e intestazioni fuori intervallo non devono andare in panico.
	d.Table.UpdateCell(widget.TableCellID{Row: 99, Col: 0}, widget.NewLabel(""))
	d.Table.UpdateHeader(widget.TableCellID{Row: -1, Col: 9}, widget.NewButton("", nil))
	d.SortBy(9)
}

func newTestApp(t *testing.T) *App {
	t.Helper()
	fa := test.NewTempApp(t)
	a := NewApp(fa)
	a.Sync = true
	LastError = nil
	return a
}

func selectTab(a *App, title string) *view {
	for _, v := range a.views {
		if v.title == title {
			a.tabs.Select(v.item)
			return v
		}
	}
	return nil
}

// exercise apre tutte le schede e controlla i contenuti principali.
func exercise(t *testing.T, a *App) {
	t.Helper()
	for _, v := range a.views {
		LastError = nil
		a.tabs.Select(v.item)
		if v.stale && a.current() == v {
			a.refresh(v)
		}
		if LastError != nil {
			t.Errorf("scheda %s: %v", v.title, LastError)
		}
	}
	selectTab(a, "Inventario")
	if a.inventory.table.n != 5 {
		t.Errorf("inventario: %d righe", a.inventory.table.n)
	}
	// Dal riepilogo all'inventario filtrato per tipo.
	a.inventory.showFiltered("vm", "")
	if a.current() != a.inventory.view || a.inventory.table.n != 2 {
		t.Errorf("inventario filtrato VM: %d", a.inventory.table.n)
	}
	a.inventory.showFiltered("", "provisional")
	if a.inventory.table.n != 1 {
		t.Errorf("inventario provvisori: %d", a.inventory.table.n)
	}
	a.inventory.showFiltered("", "")
	// Scheda nel pannello.
	a.inventory.table.Table.Select(widget.TableCellID{Row: 0, Col: 0})
	if a.inventory.shown == "" || LastError != nil {
		t.Errorf("pannello asset: %q %v", a.inventory.shown, LastError)
	}
	a.findings.showRule("dns_orphan")
	if a.current() != a.findings.view || a.findings.table.n != 1 {
		t.Errorf("incongruenze dns_orphan: %d", a.findings.table.n)
	}
	a.findings.showRule("")
	if a.findings.table.n < 2 {
		t.Errorf("tutte le incongruenze: %d", a.findings.table.n)
	}
	// La mappa ha nodi e archi.
	selectTab(a, "Mappa")
	if a.mapv.m.Len() < 4 {
		t.Errorf("mappa: %d nodi", a.mapv.m.Len())
	}
	// Finestre degli asset: una sola per asset.
	id := a.inventory.rows[0].ID
	a.openAsset(id)
	a.openAsset(id)
	if a.AssetWindows() != 1 {
		t.Errorf("finestre aperte: %d", a.AssetWindows())
	}
	a.assetWins[id].Close()
	if a.AssetWindows() != 0 {
		t.Error("finestra chiusa ancora registrata")
	}
	a.openAsset("00000000-0000-0000-0000-000000000000")
	if a.AssetWindows() != 0 || LastError == nil {
		t.Error("asset inesistente: niente errore")
	}
}

func TestAppLocal(t *testing.T) {
	a := newTestApp(t)
	a.Connect(backend.NewLocal(testseed.Seed(t), "prova"))
	exercise(t, a)
}

func TestAppRemote(t *testing.T) {
	st := testseed.Seed(t)
	srv := httptest.NewServer(api.NewWithOptions(st, api.Options{Token: "tok", Web: false}))
	defer srv.Close()
	a := newTestApp(t)
	a.ConnectWith(ConnectParams{Mode: ModeRemote, URL: srv.URL, Token: "tok"}, func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	})
	exercise(t, a)
	if a.FA.Preferences().String(prefURL) != srv.URL {
		t.Error("indirizzo non ricordato")
	}
	for _, k := range []string{prefMode, prefConfig, prefURL, prefCA} {
		if strings.Contains(a.FA.Preferences().String(k), "tok") {
			t.Errorf("il token è finito nelle preferenze (%s)", k)
		}
	}
	// Token errato: la connessione non viene sostituita.
	before := a.Backend()
	var cerr error
	a.ConnectWith(ConnectParams{Mode: ModeRemote, URL: srv.URL, Token: "no"}, func(err error) { cerr = err })
	if cerr == nil || a.Backend() != before {
		t.Errorf("token errato accettato: %v", cerr)
	}
}

func TestAppInputErrors(t *testing.T) {
	a := newTestApp(t)
	a.Connect(backend.NewLocal(testseed.Seed(t), "prova"))
	v := selectTab(a, "Indirizzi")
	filters := v.obj.(*fyne.Container).Objects[1].(*fyne.Container)
	var network *widget.Entry
	for _, o := range filters.Objects {
		if e, ok := o.(*widget.Entry); ok {
			network = e
		}
	}
	for _, bad := range []string{"10.0.0.0/33", "ciao", "10.0.0.1"} {
		LastError = nil
		network.SetText(bad)
		a.refresh(v)
		if LastError == nil {
			t.Errorf("rete %q accettata", bad)
		}
	}
	network.SetText("10.10.1.0/24")
	LastError = nil
	a.refresh(v)
	if LastError != nil || v.table.n != 3 {
		t.Errorf("rete valida: %v, %d righe", LastError, v.table.n)
	}
	for _, s := range []string{"0", "4095", "x", "-1"} {
		if _, err := parseVLAN(s); err == nil {
			t.Errorf("VLAN %q accettata", s)
		}
	}
	a.mapv.vlan.SetText("9999")
	LastError = nil
	selectTab(a, "Mappa")
	a.refresh(a.mapv.view)
	if LastError == nil {
		t.Error("VLAN della mappa non valida accettata")
	}
}

// reconnecting simula un cambio di connessione mentre una lettura è in corso.
type reconnecting struct {
	backend.Backend
	during func()
}

func (r *reconnecting) ListAssets(ctx context.Context, f store.AssetFilter) ([]store.AssetRow, error) {
	rows, err := r.Backend.ListAssets(ctx, f)
	r.during()
	return rows, err
}

func TestStaleResultsDiscarded(t *testing.T) {
	a := newTestApp(t)
	st := testseed.Seed(t)
	empty := testseed.Empty(t)
	var slow *reconnecting
	slow = &reconnecting{Backend: backend.NewLocal(st, "vecchio"), during: func() {
		slow.during = func() {}
		a.Connect(backend.NewLocal(empty, "nuovo"))
	}}
	a.Connect(slow)
	selectTab(a, "Inventario")
	// Il risultato della vecchia connessione (5 asset) non deve comparire.
	if a.inventory.table.n != 0 {
		t.Errorf("risultato della connessione precedente applicato: %d righe", a.inventory.table.n)
	}
	if !strings.Contains(a.W.Title(), "nuovo") {
		t.Errorf("titolo: %s", a.W.Title())
	}
	if a.pending != 0 {
		t.Errorf("indicatore di attività bloccato: %d", a.pending)
	}
}

func TestHostileNamesStayText(t *testing.T) {
	a := newTestApp(t)
	a.Connect(backend.NewLocal(testseed.Seed(t), "prova"))
	selectTab(a, "Inventario")
	found := false
	for i, r := range a.inventory.rows {
		if r.Name == "web <b>01</b>" {
			found = true
			l := widget.NewLabel("")
			row := -1
			for k, src := range a.inventory.table.view {
				if src == i {
					row = k
				}
			}
			a.inventory.table.Table.UpdateCell(widget.TableCellID{Row: row, Col: 0}, l)
			if l.Text != "web <b>01</b>" {
				t.Errorf("nome alterato: %q", l.Text)
			}
		}
	}
	if !found {
		t.Fatal("nome di prova non trovato")
	}
}

// Ogni casella del riepilogo porta a una scheda e la carica senza errori.
func TestSummaryCardsNavigate(t *testing.T) {
	a := newTestApp(t)
	a.Connect(backend.NewLocal(testseed.Seed(t), "prova"))
	sum := a.views[0]
	selectTab(a, "Riepilogo")
	var buttons []*widget.Button
	var walk func(o fyne.CanvasObject)
	walk = func(o fyne.CanvasObject) {
		switch x := o.(type) {
		case *widget.Button:
			buttons = append(buttons, x)
		case *widget.Card:
			walk(x.Content)
		case *fyne.Container:
			for _, c := range x.Objects {
				walk(c)
			}
		case *container.Scroll:
			walk(x.Content)
		}
	}
	walk(sum.obj)
	if len(buttons) < 10 {
		t.Fatalf("caselle trovate: %d", len(buttons))
	}
	for _, b := range buttons {
		if b.Disabled() || b.OnTapped == nil {
			t.Errorf("casella %q non cliccabile", b.Text)
			continue
		}
		selectTab(a, "Riepilogo")
		LastError = nil
		test.Tap(b)
		if a.current() == sum {
			t.Errorf("casella %q non cambia scheda", b.Text)
		}
		if LastError != nil {
			t.Errorf("casella %q: %v", b.Text, LastError)
		}
	}
}
