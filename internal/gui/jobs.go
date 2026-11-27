package gui

// Operazioni lunghe (raccolta, riconciliazione, retention, reti,
// vulnerabilità) con una finestra che ne mostra l'avanzamento e permette di
// interromperle.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
)

// jobTitles dà un nome leggibile alle operazioni.
var jobTitles = map[string]string{
	"scan":          "Scansione",
	"reconcile":     "Riconciliazione",
	"prune":         "Retention delle osservazioni",
	"networks-sync": "Importazione delle reti",
	"vulns-update":  "Aggiornamento del database delle vulnerabilità",
	"vulns-check":   "Controllo delle vulnerabilità",
}

// jobWindow è la finestra di un'operazione in corso.
type jobWindow struct {
	m        *modal
	log      *widget.Label
	scroll   *container.Scroll
	state    *widget.Label
	stop     *widget.Button
	closeB   *widget.Button
	progress *widget.ProgressBarInfinite

	mu    sync.Mutex
	lines []string
	err   error
	done  bool
}

// running vale true mentre un'operazione è in corso (una alla volta).
func (a *App) jobRunning() bool { return a.job != nil && !a.job.finished() }

func (w *jobWindow) finished() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.done
}

// runJob avvia un'operazione e ne mostra l'avanzamento; alla fine le schede
// si ricaricano. Restituisce la finestra (nil se l'operazione non parte).
func (a *App) runJob(j backend.Job) *jobWindow {
	if a.be == nil {
		a.showInfo("Operazioni", "Nessuna connessione: collegati prima a un database o a un server.")
		return nil
	}
	if !a.canWrite() {
		a.showError(backend.ErrReadOnly)
		return nil
	}
	if a.jobRunning() {
		a.showInfo("Operazioni", "È già in corso un'operazione: aspetta che finisca o interrompila.")
		a.job.m.W.RequestFocus()
		return nil
	}
	title := jobTitles[j.Op]
	if title == "" {
		title = j.Op
	}
	w := &jobWindow{progress: widget.NewProgressBarInfinite()}
	w.log = widget.NewLabel("")
	w.log.Wrapping = fyne.TextWrapWord
	w.log.TextStyle = fyne.TextStyle{Monospace: true}
	w.scroll = container.NewVScroll(w.log)
	w.state = widget.NewLabel("In corso…")
	w.state.Importance = widget.MediumImportance
	ctx, cancel := context.WithCancel(context.Background())
	w.stop = widget.NewButtonWithIcon("Interrompi", theme.MediaStopIcon(), func() {
		cancel()
		w.stop.Disable()
		w.state.SetText("Interruzione in corso…")
	})
	w.closeB = widget.NewButtonWithIcon("Chiudi", theme.CancelIcon(), func() { w.m.Hide() })
	w.closeB.Disable()
	where := "su questo computer"
	if a.be.ConfigPath() == "" {
		where = "sul server"
	}
	head := widget.NewLabelWithStyle(title+" ("+where+")", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	w.m = a.newModal(nil, title, container.NewBorder(
		container.NewVBox(head, w.progress),
		container.NewBorder(nil, nil, nil, container.NewHBox(w.stop, w.closeB), w.state),
		nil, nil, w.scroll))
	// Chiudere la finestra non ferma un'operazione in corso: resta in
	// background e la barra di stato ne dice l'esito.
	w.m.Resize(fyne.NewSize(760, 480))
	w.m.Show()
	a.job = w
	be, gen := a.be, a.gen
	a.setBusy(+1)
	logf := func(f string, args ...any) {
		line := fmt.Sprintf(f, args...)
		w.mu.Lock()
		w.lines = append(w.lines, line)
		text := strings.Join(w.lines, "\n")
		w.mu.Unlock()
		a.ui(func() {
			w.log.SetText(text)
			w.scroll.ScrollToBottom()
		})
	}
	t0 := time.Now()
	run := func() {
		defer cancel()
		err := be.Run(ctx, j, logf)
		w.mu.Lock()
		w.err, w.done = err, true
		w.mu.Unlock()
		a.ui(func() {
			a.setBusy(-1)
			w.progress.Stop()
			w.progress.Hide()
			w.stop.Disable()
			w.closeB.Enable()
			d := time.Since(t0).Round(time.Second)
			switch {
			case err == nil:
				w.state.SetText(fmt.Sprintf("Completata in %s.", d))
				w.state.Importance = widget.SuccessImportance
				a.lastAction = strings.ToLower(title[:1]) + title[1:] + " completata alle " + time.Now().Format("15:04:05")
			case errors.Is(err, context.Canceled):
				w.state.SetText("Interrotta.")
				w.state.Importance = widget.WarningImportance
				a.lastAction = strings.ToLower(title[:1]) + title[1:] + " interrotta"
			default:
				w.state.SetText("Non riuscita: " + oneLine(err.Error()))
				w.state.Importance = widget.DangerImportance
				LastError = err
				a.lastAction = strings.ToLower(title[:1]) + title[1:] + " non riuscita"
			}
			w.state.Refresh()
			if gen != a.gen {
				return
			}
			a.setStatus("")
			for _, v := range a.views {
				v.stale = true
			}
			a.afterChange()
			a.updateMenu()
		})
	}
	if a.Sync {
		run()
	} else {
		go run()
	}
	return w
}

// text restituisce l'avanzamento (per i test).
func (w *jobWindow) text() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.lines, "\n")
}
