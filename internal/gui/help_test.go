package gui

import (
	"strings"
	"testing"

	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/help"
	"netdesk/internal/testseed"
)

func TestHelpWindow(t *testing.T) {
	a := newTestApp(t)
	a.Connect(backend.NewLocal(testseed.Seed(t), "prova"))
	// F1 dalla scheda Incongruenze apre l'argomento giusto.
	selectTab(a, "Incongruenze")
	a.ShowHelp("")
	if a.help == nil || a.help.current != "riconciliazione" {
		t.Fatalf("F1 da Incongruenze: %+v", a.help)
	}
	// Ogni scheda ha un argomento esistente.
	for _, v := range a.views {
		id, ok := help.ForView[v.title]
		if !ok {
			t.Errorf("scheda %q senza argomento della guida", v.title)
			continue
		}
		if _, ok := help.Get(id); !ok {
			t.Errorf("scheda %q: argomento %q inesistente", v.title, id)
		}
	}
	h := a.help
	// I collegamenti interni portano all'argomento e si torna indietro.
	h.open("introduzione", true)
	links := helpLinks(h.body.Segments)
	if len(links) == 0 {
		t.Fatal("nessun collegamento nell'introduzione")
	}
	var toSources func()
	for _, l := range links {
		if l.URL != nil && l.URL.Opaque == "sorgenti" {
			toSources = l.OnTapped
		}
		if l.OnTapped == nil {
			t.Errorf("collegamento %q senza gestore", l.Text)
		}
	}
	if toSources == nil {
		t.Fatal("collegamento a Sorgenti assente")
	}
	toSources()
	if h.current != "sorgenti" || h.title.Text != "Sorgenti" {
		t.Errorf("dopo il collegamento: %s", h.current)
	}
	h.back()
	if h.current != "introduzione" {
		t.Errorf("indietro: %s", h.current)
	}
	h.back() // cronologia vuota: niente panico
	// Ogni argomento si rende senza errori e con i collegamenti collegati.
	for _, tp := range help.Topics() {
		h.open(tp.ID, false)
		if len(h.body.Segments) == 0 {
			t.Errorf("%s: niente da mostrare", tp.ID)
		}
		for _, l := range helpLinks(h.body.Segments) {
			if l.OnTapped == nil {
				t.Errorf("%s: collegamento %q senza gestore", tp.ID, l.Text)
			}
		}
	}
	// Nessuno spazio finale in un segmento seguito da un altro (Fyne lo perderebbe).
	var check func(segs []widget.RichTextSegment)
	check = func(segs []widget.RichTextSegment) {
		for i, sg := range segs {
			switch x := sg.(type) {
			case *widget.ListSegment:
				check(x.Items)
			case *widget.ParagraphSegment:
				check(x.Texts)
			case *widget.TextSegment:
				if i+1 < len(segs) && strings.HasSuffix(x.Text, " ") {
					if _, ok := segs[i+1].(*widget.TextSegment); ok {
						t.Errorf("spazio finale prima di un altro segmento: %q", x.Text)
					}
				}
			}
		}
	}
	for _, tp := range help.Topics() {
		h.open(tp.ID, false)
		check(h.body.Segments)
	}
	// Ricerca.
	h.search.SetText("token")
	if len(h.shown) == 0 || len(h.shown) == len(help.Topics()) {
		t.Errorf("risultati della ricerca: %d", len(h.shown))
	}
	h.search.SetText("parolachenonce")
	if len(h.shown) != 0 {
		t.Error("ricerca senza risultati")
	}
	h.search.SetText("")
	if len(h.shown) != len(help.Topics()) {
		t.Error("ricerca svuotata: elenco non ripristinato")
	}
	// Una sola finestra: un secondo F1 riusa quella aperta.
	a.ShowHelp("api")
	if a.help != h || h.current != "api" {
		t.Error("seconda apertura")
	}
	h.w.Close()
	if a.help != nil {
		t.Error("finestra chiusa ancora registrata")
	}
}
