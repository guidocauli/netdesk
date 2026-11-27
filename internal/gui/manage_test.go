package gui

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/api"
	"netdesk/internal/backend"
	"netdesk/internal/store"
	"netdesk/internal/testseed"
)

// buttons raccoglie i pulsanti di un albero di widget, per testo.
func buttons(o fyne.CanvasObject) map[string]*widget.Button {
	out := map[string]*widget.Button{}
	var walk func(fyne.CanvasObject)
	walk = func(o fyne.CanvasObject) {
		switch x := o.(type) {
		case *widget.Button:
			out[x.Text] = x
		case *fyne.Container:
			for _, c := range x.Objects {
				walk(c)
			}
		case *container.Scroll:
			walk(x.Content)
		case *container.AppTabs:
			for _, it := range x.Items {
				walk(it.Content)
			}
		case *container.Split:
			walk(x.Leading)
			walk(x.Trailing)
		}
	}
	walk(o)
	return out
}

func assetID(t *testing.T, be backend.Backend, name string) string {
	t.Helper()
	rows, _ := be.ListAssets(context.Background(), store.AssetFilter{})
	for _, r := range rows {
		if r.Name == name {
			return r.ID
		}
	}
	t.Fatalf("asset %s assente", name)
	return ""
}

func TestAssetActionsButtons(t *testing.T) {
	a := newTestApp(t)
	be := backend.NewLocal(testseed.Seed(t), "prova")
	a.Connect(be)
	ctx := context.Background()
	prov, _ := be.GetAsset(ctx, assetID(t, be, "10.10.1.99"))
	b := buttons(assetDetailContent(a, prov, true))
	for _, want := range []string{"Modifica…", "Conferma…", "Ritira", "Unisci…"} {
		if b[want] == nil || b[want].Disabled() {
			t.Errorf("provvisorio: pulsante %q assente o spento", want)
		}
	}
	if b["Riattiva"] != nil || b["Separa…"] != nil {
		t.Error("provvisorio: pulsanti fuori luogo")
	}
	// Un asset ritirato: si riattiva, non si ritira né si unisce.
	gal := assetID(t, be, "galaxy")
	if err := be.Retire(ctx, gal); err != nil {
		t.Fatal(err)
	}
	d, _ := be.GetAsset(ctx, gal)
	b = buttons(assetDetailContent(a, d, false))
	if b["Riattiva"] == nil || b["Ritira"] != nil || b["Unisci…"] != nil {
		t.Errorf("ritirato: %v", keys(b))
	}
}

func keys(m map[string]*widget.Button) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestReadOnlyRemote(t *testing.T) {
	st := testseed.Seed(t)
	srv := httptest.NewServer(api.NewWithOptions(st, api.Options{Token: "tok", Write: false}))
	defer srv.Close()
	a := newTestApp(t)
	a.ConnectWith(ConnectParams{Mode: ModeRemote, URL: srv.URL, Token: "tok"}, nil)
	if a.canWrite() {
		t.Fatal("server senza api.write considerato scrivibile")
	}
	if !strings.Contains(a.status.Text, "sola lettura") {
		t.Errorf("stato: %q", a.status.Text)
	}
	d, _ := a.be.GetAsset(context.Background(), assetID(t, a.be, "galaxy"))
	for name, btn := range buttons(assetDetailContent(a, d, true)) {
		if name != "Finestra" && !btn.Disabled() {
			t.Errorf("pulsante %q acceso in sola lettura", name)
		}
	}
	selectTab(a, "Reti")
	for _, btn := range a.networks.btns {
		if !btn.Disabled() {
			t.Errorf("pulsante %q delle reti acceso in sola lettura", btn.Text)
		}
	}
	// Anche chiamata direttamente, la scrittura è rifiutata prima di partire.
	LastError = nil
	a.mutate("x", func(ctx context.Context, be backend.Backend) error { return be.Retire(ctx, d.ID) }, nil)
	if !errors.Is(LastError, backend.ErrReadOnly) {
		t.Errorf("scrittura in sola lettura: %v", LastError)
	}
	if got, _ := st.GetAsset(context.Background(), d.ID); got.Status != "active" {
		t.Error("l'asset è stato modificato nonostante la sola lettura")
	}
}

func TestMutateRefreshesAndClosesMerged(t *testing.T) {
	a := newTestApp(t)
	be := backend.NewLocal(testseed.Seed(t), "prova")
	a.Connect(be)
	gal, web := assetID(t, be, "galaxy"), assetID(t, be, "web <b>01</b>")
	selectTab(a, "Inventario")
	a.inventory.showDetail(web)
	a.openAsset(web)
	a.openAsset(gal)
	if a.AssetWindows() != 2 {
		t.Fatalf("finestre: %d", a.AssetWindows())
	}
	var done bool
	a.mutate("uniti", func(ctx context.Context, be backend.Backend) error { return be.Merge(ctx, web, gal) }, func() { done = true })
	if !done || LastError != nil {
		t.Fatalf("unione: %v", LastError)
	}
	// La finestra dell'asset sparito si chiude, l'altra si aggiorna.
	if a.AssetWindows() != 1 || a.assetWins[gal] == nil {
		t.Errorf("finestre dopo l'unione: %d", a.AssetWindows())
	}
	if a.inventory.shown != "" {
		t.Error("il pannello mostra ancora l'asset sparito")
	}
	if a.inventory.table.n != 4 {
		t.Errorf("inventario non ricaricato: %d righe", a.inventory.table.n)
	}
	if !strings.Contains(a.status.Text, "uniti") {
		t.Errorf("stato: %q", a.status.Text)
	}
	// Un errore di validazione arriva all'utente così com'è.
	LastError = nil
	a.mutate("x", func(ctx context.Context, be backend.Backend) error { return be.Merge(ctx, gal, gal) }, nil)
	if !store.IsInvalid(LastError) {
		t.Errorf("errore di validazione: %v", LastError)
	}
}

func TestFindingButtons(t *testing.T) {
	a := newTestApp(t)
	be := backend.NewLocal(testseed.Seed(t), "prova")
	a.Connect(be)
	fv := a.findings
	selectTab(a, "Incongruenze")
	for _, b := range fv.btns {
		if !b.Disabled() {
			t.Errorf("%q acceso senza selezione", b.Text)
		}
	}
	row := func(rule string) int {
		for k, src := range fv.table.view {
			if fv.rows[src].Rule == rule {
				return k
			}
		}
		t.Fatalf("regola %s assente", rule)
		return -1
	}
	fv.table.Table.Select(widget.TableCellID{Row: row("provisional_asset")})
	if fv.btns["open"].Disabled() || fv.btns["accept"].Disabled() || !fv.btns["unaccept"].Disabled() || !fv.btns["merge"].Disabled() {
		t.Error("pulsanti per un provvisorio")
	}
	if a.AssetWindows() != 0 {
		t.Error("la selezione ha aperto una finestra")
	}
	fv.table.Table.Select(widget.TableCellID{Row: row("dns_orphan")})
	if !fv.btns["open"].Disabled() {
		t.Error("'Apri asset' acceso per un record DNS")
	}
	// Accettata: si vede tra le accettate e si può revocare.
	r := fv.rows[fv.table.Selected()]
	until := time.Now().Add(24 * time.Hour)
	if err := be.Accept(context.Background(), r.ID, "failover", &until); err != nil {
		t.Fatal(err)
	}
	fv.state.SetSelected(stateLabels[store.FindingsAccepted])
	if len(fv.rows) != 1 || !strings.Contains(ackText(fv.rows[0]), "failover") {
		t.Fatalf("accettate: %+v", fv.rows)
	}
	fv.table.Table.Select(widget.TableCellID{Row: 0})
	if fv.btns["unaccept"].Disabled() || !fv.btns["accept"].Disabled() {
		t.Error("pulsanti per un'accettata")
	}
}

func TestDuplicateFromGUI(t *testing.T) {
	st := testseed.Seed(t)
	ctx := context.Background()
	be := backend.NewLocal(st, "prova")
	// Due asset con lo stesso MAC globale da sorgenti diverse: proposta.
	gal := assetID(t, be, "galaxy")
	if _, err := st.DB.Exec(`INSERT INTO interface (id, asset_id, name, mac) VALUES ('11111111-1111-1111-1111-111111111111', '` + assetID(t, be, "sw01") + `', 'mgmt', 'bc:24:11:00:00:01')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reconcile(ctx, 7); err != nil {
		t.Fatal(err)
	}
	a := newTestApp(t)
	a.Connect(be)
	a.findings.showRule(store.RuleDuplicate)
	if len(a.findings.rows) != 1 {
		t.Fatalf("proposte: %d", len(a.findings.rows))
	}
	f := a.findings.rows[0]
	ida, idb, na, nb, ok := pairIDs(f)
	if !ok || (ida != gal && idb != gal) || na == "" || nb == "" {
		t.Fatalf("coppia: %v %s %s %s %s", ok, ida, idb, na, nb)
	}
	if s, id := findingSubject(f.Subject, f.Detail); !strings.Contains(s, "↔") || id == "" {
		t.Errorf("soggetto della coppia: %q %q", s, id)
	}
	a.findings.table.Table.Select(widget.TableCellID{Row: 0})
	if a.findings.btns["merge"].Disabled() || a.findings.btns["distinct"].Disabled() {
		t.Error("pulsanti dei doppioni spenti")
	}
	a.mutate("distinti", func(ctx context.Context, be backend.Backend) error { return be.Distinct(ctx, ida, idb) }, nil)
	if LastError != nil {
		t.Fatal(LastError)
	}
	st.Reconcile(ctx, 7)
	a.findings.showRule(store.RuleDuplicate)
	if len(a.findings.rows) != 0 {
		t.Error("proposta ricomparsa dopo 'distinti'")
	}
}

func TestNetworksAndActionsViews(t *testing.T) {
	a := newTestApp(t)
	be := backend.NewLocal(testseed.Seed(t), "prova")
	a.Connect(be)
	ctx := context.Background()
	if _, err := be.CreateNetwork(ctx, store.NetworkInput{CIDR: "10.10.1.0/24", VLANID: 10, Name: "servizi"}); err != nil {
		t.Fatal(err)
	}
	selectTab(a, "Reti")
	if a.networks.table.n != 1 || a.networks.rows[0].IPs != 3 || originLabel(string(a.networks.rows[0].Origin)) != "a mano" {
		t.Fatalf("reti: %+v", a.networks.rows)
	}
	a.showIPsIn("10.10.1.0/24")
	if a.current() != a.ipsView || a.ipsView.table.n != 3 {
		t.Errorf("indirizzi della rete: %d", a.ipsView.table.n)
	}
	v := selectTab(a, "Registro")
	if v.table.n != 1 {
		t.Errorf("registro: %d", v.table.n)
	}
	for _, c := range []struct {
		vlan, vni string
		ok        bool
	}{{"10", "", true}, {"", "5000", true}, {"x", "", false}, {"", "-1", false}, {" 7 ", " ", true}} {
		_, err := networkInput("10.0.0.0/24", c.vlan, c.vni, "", "", "")
		if (err == nil) != c.ok {
			t.Errorf("vlan %q vni %q: %v", c.vlan, c.vni, err)
		}
	}
	if d, err := parseDay(""); d != nil || err != nil {
		t.Error("data vuota")
	}
	if d, err := parseDay("2027-01-31"); err != nil || d.Day() != 31 || d.Hour() != 23 {
		t.Errorf("data: %v %v", d, err)
	}
	if _, err := parseDay("31/01/2027"); err == nil {
		t.Error("data in formato sbagliato accettata")
	}
}
