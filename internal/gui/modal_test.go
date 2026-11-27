package gui

import (
	"errors"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func TestModalForm(t *testing.T) {
	a := newTestApp(t)
	e := widget.NewEntry()
	var got []bool
	m := a.formModal("Prova", "Salva", "Annulla", []*widget.FormItem{widget.NewFormItem("Nome", e)}, func(ok bool) { got = append(got, ok) })
	m.Show()
	if !blocked(a.W) {
		t.Error("finestra principale non segnata come bloccata")
	}
	if m.W == a.W || a.W.Canvas().Overlays().Top() != m.blocker {
		t.Fatal("il dialogo non è una finestra propria o la finestra madre non è bloccata")
	}
	if _, ok := a.W.Canvas().Overlays().Top().(*widget.PopUp); ok {
		t.Fatal("dialogo sovrapposto alla finestra principale")
	}
	// Un clic sulla finestra madre non arriva ai suoi controlli.
	test.Tap(m.blocker)
	var f *widget.Form
	for _, o := range test.LaidOutObjects(m.W.Content()) {
		if ff, ok := o.(*widget.Form); ok {
			f = ff
		}
	}
	f.OnSubmit()
	if blocked(a.W) {
		t.Error("finestra principale ancora bloccata")
	}
	if len(got) != 1 || !got[0] || !m.closed || a.W.Canvas().Overlays().Top() != nil {
		t.Fatalf("conferma: %v chiuso=%v", got, m.closed)
	}
	// Chiudere la finestra equivale ad annullare, una sola volta.
	got = nil
	m = a.formModal("Prova", "Salva", "Annulla", nil, func(ok bool) { got = append(got, ok) })
	m.Show()
	m.W.Close()
	m.Hide()
	if len(got) != 1 || got[0] || a.W.Canvas().Overlays().Top() != nil {
		t.Fatalf("chiusura: %v", got)
	}
}

func TestModalConfirmEscape(t *testing.T) {
	a := newTestApp(t)
	var got []bool
	m := a.showConfirm("Domanda", "Sicuro?", func(ok bool) { got = append(got, ok) })
	m.W.Canvas().OnTypedKey()(&fyne.KeyEvent{Name: fyne.KeyEscape})
	if len(got) != 1 || got[0] || !m.closed {
		t.Fatalf("Esc: %v", got)
	}
	// Dialoghi annidati: ognuno blocca la propria madre e la libera.
	outer := a.newModal(nil, "Fuori", widget.NewLabel("x"))
	outer.Show()
	inner := a.messageModal(outer.W, "Dentro", "y", nil)
	if outer.W.Canvas().Overlays().Top() != inner.blocker || a.W.Canvas().Overlays().Top() != outer.blocker {
		t.Fatal("blocchi annidati")
	}
	inner.Hide()
	outer.Hide()
	if outer.W.Canvas().Overlays().Top() != nil || a.W.Canvas().Overlays().Top() != nil {
		t.Fatal("blocchi rimasti")
	}
}

func TestModalError(t *testing.T) {
	a := newTestApp(t)
	n := len(openModals)
	a.showError(errors.New("guasto"))
	if LastError == nil || len(openModals) != n+1 || openModals[len(openModals)-1].W.Title() != "Errore" {
		t.Fatal("errore non mostrato in una finestra")
	}
	openModals[len(openModals)-1].Hide()
}
