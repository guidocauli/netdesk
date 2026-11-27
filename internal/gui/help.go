package gui

// Finestra della guida in linea: indice, ricerca, collegamenti fra argomenti.
// F1 apre l'argomento della scheda corrente.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/help"
	"netdesk/internal/version"
)

// helpWindow è la finestra della guida (una sola per applicazione).
type helpWindow struct {
	w       fyne.Window
	list    *widget.List
	search  *widget.Entry
	body    *widget.RichText
	scroll  *container.Scroll
	title   *widget.Label
	shown   []help.Topic // argomenti nell'elenco (tutti o i risultati)
	snips   []string
	current string
	history []string
}

// ShowHelp apre la guida sull'argomento id (vuoto = quello della scheda corrente).
func (a *App) ShowHelp(id string) {
	if id == "" {
		if v := a.current(); v != nil {
			id = help.ForView[v.title]
		}
	}
	if id == "" {
		id = "introduzione"
	}
	if a.help == nil {
		a.help = newHelpWindow(a)
	}
	a.help.open(id, true)
	a.help.w.Show()
	fitScreen(a.help.w)
	a.help.w.RequestFocus()
}

func newHelpWindow(a *App) *helpWindow {
	h := &helpWindow{}
	h.w = a.FA.NewWindow("Guida di " + version.Name)
	h.w.SetIcon(Icon)
	h.title = widget.NewLabelWithStyle("", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	h.body = widget.NewRichText()
	h.body.Wrapping = fyne.TextWrapWord
	h.scroll = container.NewVScroll(h.body)
	h.shown = help.Topics()
	h.list = widget.NewList(func() int { return len(h.shown) },
		func() fyne.CanvasObject {
			l := widget.NewLabel("")
			l.Truncation = fyne.TextTruncateEllipsis
			return l
		},
		func(i widget.ListItemID, o fyne.CanvasObject) {
			if i >= len(h.shown) {
				return
			}
			t := h.shown[i].Title
			if i < len(h.snips) && h.snips[i] != "" {
				t += " — " + h.snips[i]
			}
			o.(*widget.Label).SetText(t)
		})
	h.list.OnSelected = func(i widget.ListItemID) {
		if i < len(h.shown) && h.shown[i].ID != h.current {
			h.open(h.shown[i].ID, true)
		}
	}
	h.search = widget.NewEntry()
	h.search.SetPlaceHolder("Cerca nella guida")
	h.search.OnChanged = func(q string) { h.filter(q) }
	back := widget.NewButton("Indietro", func() { h.back() })
	left := container.NewBorder(h.search, nil, nil, nil, h.list)
	right := container.NewBorder(container.NewBorder(nil, nil, back, nil, h.title), widget.NewLabel(version.Banner()), nil, nil, h.scroll)
	split := container.NewHSplit(left, right)
	split.Offset = 0.28
	h.w.SetContent(shrinkable(split, mainMinCap))
	h.w.Resize(fyne.NewSize(1000, 720))
	h.w.SetOnClosed(func() { a.help = nil })
	h.w.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyF, Modifier: fyne.KeyModifierShortcutDefault}, func(fyne.Shortcut) { h.w.Canvas().Focus(h.search) })
	return h
}

// open mostra un argomento; con remember lo aggiunge alla cronologia.
func (h *helpWindow) open(id string, remember bool) {
	t, ok := help.Get(id)
	if !ok {
		return
	}
	if remember && h.current != "" && h.current != id {
		h.history = append(h.history, h.current)
	}
	h.current = id
	h.title.SetText(t.Title)
	// Il titolo è già sopra: il corpo parte dalla prima sezione.
	body := t.Body
	if _, rest, ok := strings.Cut(body, "\n"); ok && strings.HasPrefix(body, "# ") {
		body = rest
	}
	h.body.ParseMarkdown(body)
	h.body.Segments = fixSpaces(h.body.Segments)
	h.wireLinks(h.body.Segments)
	h.body.Refresh()
	h.scroll.ScrollToTop()
	for i, s := range h.shown {
		if s.ID == id {
			h.list.Select(i)
			break
		}
	}
}

func (h *helpWindow) back() {
	if n := len(h.history); n > 0 {
		id := h.history[n-1]
		h.history = h.history[:n-1]
		h.open(id, false)
	}
}

// filter mostra solo gli argomenti che contengono tutte le parole cercate.
func (h *helpWindow) filter(q string) {
	if strings.TrimSpace(q) == "" {
		h.shown, h.snips = help.Topics(), nil
	} else {
		res := help.Search(q)
		h.shown, h.snips = make([]help.Topic, len(res)), make([]string, len(res))
		for i, r := range res {
			h.shown[i], h.snips[i] = r.Topic, r.Snippet
		}
	}
	h.list.UnselectAll()
	h.list.Refresh()
	if len(h.shown) > 0 && strings.TrimSpace(q) != "" {
		h.open(h.shown[0].ID, true)
	}
}

// wireLinks fa aprire nella guida i collegamenti help:argomento.
func (h *helpWindow) wireLinks(segs []widget.RichTextSegment) {
	for _, s := range segs {
		switch x := s.(type) {
		case *widget.HyperlinkSegment:
			if x.URL != nil && x.URL.Scheme == "help" {
				id := x.URL.Opaque
				x.OnTapped = func() { h.open(id, true) }
			} else {
				// La guida non porta fuori dal programma.
				x.OnTapped = func() {}
			}
		case *widget.ListSegment:
			h.wireLinks(x.Items)
		case *widget.ParagraphSegment:
			h.wireLinks(x.Texts)
		case *widget.TableSegment:
			for _, c := range x.Headers {
				h.wireLinks(c)
			}
			for _, r := range x.Rows {
				for _, c := range r {
					h.wireLinks(c)
				}
			}
		}
	}
}

// fixSpaces aggira una resa di Fyne che perde lo spazio finale di un
// segmento di testo seguito da un altro (es. "; " prima di un codice in linea
// o lo spazio di un a capo): lo spazio passa all'inizio del segmento dopo,
// dove viene mantenuto.
func fixSpaces(segs []widget.RichTextSegment) []widget.RichTextSegment {
	out := segs[:0]
	for i := 0; i < len(segs); i++ {
		switch x := segs[i].(type) {
		case *widget.ListSegment:
			x.Items = fixSpaces(x.Items)
		case *widget.ParagraphSegment:
			x.Texts = fixSpaces(x.Texts)
		case *widget.TextSegment:
			if i+1 < len(segs) {
				if next, ok := segs[i+1].(*widget.TextSegment); ok && strings.TrimRight(x.Text, " ") != x.Text {
					x.Text = strings.TrimRight(x.Text, " ")
					if !strings.HasPrefix(next.Text, " ") {
						next.Text = " " + next.Text
					}
					if x.Text == "" {
						continue // era solo uno spazio
					}
				}
			}
		}
		out = append(out, segs[i])
	}
	return out
}

// helpLinks elenca i collegamenti di un testo reso (per i test).
func helpLinks(segs []widget.RichTextSegment) []*widget.HyperlinkSegment {
	var out []*widget.HyperlinkSegment
	for _, s := range segs {
		switch x := s.(type) {
		case *widget.HyperlinkSegment:
			out = append(out, x)
		case *widget.ListSegment:
			out = append(out, helpLinks(x.Items)...)
		case *widget.ParagraphSegment:
			out = append(out, helpLinks(x.Texts)...)
		}
	}
	return out
}
