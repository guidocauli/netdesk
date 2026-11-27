package gui

// Finestre modali vere: ogni dialogo è una finestra del sistema, che si
// sposta e si ridimensiona, mentre la finestra da cui è aperto resta nitida
// (niente sfocatura né scurimento) ma non accetta clic finché il dialogo è
// aperto: un clic la riporta al dialogo.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"errors"
	"fmt"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
)

// modal è un dialogo in una finestra propria.
type modal struct {
	a        *App
	W        fyne.Window
	parent   fyne.Window
	blocker  *modalBlocker
	onClosed []func()
	closed   bool
}

// modalBlocker copre la finestra madre senza disegnare nulla: assorbe clic,
// trascinamenti e rotellina, e un clic riporta in primo piano il dialogo.
type modalBlocker struct {
	widget.BaseWidget
	m *modal
}

func (b *modalBlocker) CreateRenderer() fyne.WidgetRenderer {
	return widget.NewSimpleRenderer(canvas.NewRectangle(color.Transparent))
}
func (b *modalBlocker) Tapped(*fyne.PointEvent)          { b.m.W.RequestFocus() }
func (b *modalBlocker) TappedSecondary(*fyne.PointEvent) { b.m.W.RequestFocus() }
func (b *modalBlocker) DoubleTapped(*fyne.PointEvent)    {}
func (b *modalBlocker) Scrolled(*fyne.ScrollEvent)       {}
func (b *modalBlocker) Dragged(*fyne.DragEvent)          {}
func (b *modalBlocker) DragEnd()                         {}

// blocked dice se un dialogo blocca la finestra w: le scorciatoie di
// tastiera di w (che non passano dal blocco) allora non aprono altro.
func blocked(w fyne.Window) bool {
	for _, m := range openModals {
		if m.parent == w && !m.closed {
			return true
		}
	}
	return false
}

// openModals conta i dialoghi aperti (per i test).
var openModals []*modal

// newModal prepara un dialogo; parent nil = finestra principale.
func (a *App) newModal(parent fyne.Window, title string, content fyne.CanvasObject) *modal {
	if parent == nil {
		parent = a.W
	}
	m := &modal{a: a, parent: parent}
	m.W = a.FA.NewWindow(title)
	m.W.SetIcon(Icon)
	m.W.SetContent(shrinkable(container.NewPadded(content), dialogMinCap))
	m.W.SetOnClosed(m.cleanup)
	m.W.Canvas().SetOnTypedKey(func(k *fyne.KeyEvent) {
		if k.Name == fyne.KeyEscape {
			m.Hide()
		}
	})
	return m
}

// Show apre il dialogo al centro dello schermo e blocca la finestra madre.
func (m *modal) Show() {
	if m.closed {
		return
	}
	m.blocker = &modalBlocker{m: m}
	m.blocker.ExtendBaseWidget(m.blocker)
	m.parent.Canvas().Overlays().Add(m.blocker)
	m.W.CenterOnScreen()
	m.W.Show()
	fitScreen(m.W)
	openModals = append(openModals, m)
}

// Hide chiude il dialogo.
func (m *modal) Hide() {
	if m.closed {
		return
	}
	m.W.Close()
	m.cleanup() // in alcuni driver Close non chiama SetOnClosed
}

func (m *modal) cleanup() {
	if m.closed {
		return
	}
	m.closed = true
	if m.blocker != nil {
		m.parent.Canvas().Overlays().Remove(m.blocker)
	}
	for i, o := range openModals {
		if o == m {
			openModals = append(openModals[:i], openModals[i+1:]...)
			break
		}
	}
	for _, f := range m.onClosed {
		f()
	}
	m.parent.RequestFocus()
}

// Resize imposta la dimensione iniziale.
func (m *modal) Resize(s fyne.Size) { m.W.Resize(s) }

// SetOnClosed aggiunge una funzione da chiamare alla chiusura.
func (m *modal) SetOnClosed(f func()) { m.onClosed = append(m.onClosed, f) }

// Focus mette il cursore in un campo del dialogo.
func (m *modal) Focus(o fyne.Focusable) { m.W.Canvas().Focus(o) }

// buttonsRow mette i pulsanti in basso a destra.
func buttonsRow(b ...fyne.CanvasObject) fyne.CanvasObject {
	return container.NewHBox(append([]fyne.CanvasObject{layout.NewSpacer()}, b...)...)
}

// messageModal mostra un messaggio con un solo pulsante.
func (a *App) messageModal(parent fyne.Window, title, msg string, icon fyne.Resource) *modal {
	l := widget.NewLabel(msg)
	l.Wrapping = fyne.TextWrapWord
	var m *modal
	ok := widget.NewButton("OK", func() { m.Hide() })
	ok.Importance = widget.HighImportance
	body := fyne.CanvasObject(l)
	if icon != nil {
		body = container.NewBorder(nil, nil, container.NewVBox(widget.NewIcon(icon)), nil, l)
	}
	m = a.newModal(parent, title, container.NewBorder(nil, buttonsRow(ok), nil, nil, container.NewVScroll(body)))
	m.Resize(fyne.NewSize(480, 200))
	m.Show()
	m.Focus(ok)
	return m
}

// ShowError mostra un errore in una finestra di dialogo.
func (a *App) ShowError(err error) { a.showError(err) }

// showInfo è il sostituto di dialog.ShowInformation.
func (a *App) showInfo(title, msg string) { a.messageModal(nil, title, msg, theme.InfoIcon()) }

// showErrorIn mostra un errore sopra la finestra parent.
func (a *App) showErrorIn(parent fyne.Window, err error) {
	LastError = err
	if errors.Is(err, backend.ErrUnauthorized) {
		err = fmt.Errorf("%w: riconnettersi con il token giusto", err)
	}
	a.messageModal(parent, "Errore", err.Error(), theme.ErrorIcon())
}

// showConfirm è il sostituto di dialog.ShowConfirm.
func (a *App) showConfirm(title, msg string, cb func(bool)) *modal {
	l := widget.NewLabel(msg)
	l.Wrapping = fyne.TextWrapWord
	answered := false
	var m *modal
	answer := func(ok bool) {
		if answered {
			return
		}
		answered = true
		m.Hide()
		cb(ok)
	}
	yes := widget.NewButtonWithIcon("Sì", theme.ConfirmIcon(), func() { answer(true) })
	yes.Importance = widget.HighImportance
	no := widget.NewButtonWithIcon("No", theme.CancelIcon(), func() { answer(false) })
	m = a.newModal(nil, title, container.NewBorder(nil, buttonsRow(no, yes), nil, nil, l))
	m.SetOnClosed(func() { answer(false) })
	m.Resize(fyne.NewSize(500, 200))
	m.Show()
	return m
}

// formModal è il sostituto di dialog.NewForm: il pulsante di conferma resta
// spento finché i campi con validazione non sono validi; chiudere la
// finestra equivale ad annullare. Il dialogo va mostrato con Show.
func (a *App) formModal(title, confirm, dismiss string, items []*widget.FormItem, cb func(bool)) *modal {
	f := widget.NewForm(items...)
	answered := false
	var m *modal
	answer := func(ok bool) {
		if answered {
			return
		}
		answered = true
		m.Hide()
		cb(ok)
	}
	f.SubmitText, f.CancelText = confirm, dismiss
	f.OnSubmit = func() { answer(true) }
	f.OnCancel = func() { answer(false) }
	f.Refresh()
	m = a.newModal(nil, title, container.NewVScroll(f))
	m.SetOnClosed(func() { answer(false) })
	return m
}

// fileSave apre la scelta del file da salvare in una finestra propria.
func (a *App) fileSave(parent fyne.Window, name string, cb func(fyne.URIWriteCloser, error)) {
	m := a.newModal(parent, "Salva", widget.NewLabel(""))
	done := false
	d := dialog.NewFileSave(func(w fyne.URIWriteCloser, err error) {
		done = true
		m.Hide()
		cb(w, err)
	}, m.W)
	d.SetFileName(name)
	m.SetOnClosed(func() {
		if !done {
			done = true
			cb(nil, nil)
		}
	})
	m.Resize(fyne.NewSize(820, 600))
	m.Show()
	d.Resize(fyne.NewSize(800, 580))
	d.Show()
}

// fileOpen apre la scelta del file da leggere in una finestra propria.
func (a *App) fileOpen(parent fyne.Window, cb func(fyne.URIReadCloser, error)) {
	m := a.newModal(parent, "Apri", widget.NewLabel(""))
	done := false
	d := dialog.NewFileOpen(func(r fyne.URIReadCloser, err error) {
		done = true
		m.Hide()
		cb(r, err)
	}, m.W)
	m.SetOnClosed(func() {
		if !done {
			done = true
			cb(nil, nil)
		}
	})
	m.Resize(fyne.NewSize(820, 600))
	m.Show()
	d.Resize(fyne.NewSize(800, 580))
	d.Show()
}

// textModal mostra un testo lungo con il solo pulsante Chiudi.
func (a *App) textModal(title string, content fyne.CanvasObject, size fyne.Size) *modal {
	var m *modal
	cl := widget.NewButton("Chiudi", func() { m.Hide() })
	m = a.newModal(nil, title, container.NewBorder(nil, buttonsRow(cl), nil, nil, content))
	m.Resize(size)
	m.Show()
	return m
}
