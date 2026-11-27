package gui

import (
	"context"
	"errors"
	"os"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/config"
)

// Modalità di connessione.
const (
	ModeLocal  = "Database locale"
	ModeRemote = "Server NetDesk remoto"
)

// Preferenze ricordate fra un avvio e l'altro. Il token non è mai salvato.
const (
	prefMode   = "connection.mode"
	prefConfig = "connection.config"
	prefURL    = "connection.url"
	prefCA     = "connection.ca"
)

// ConnectParams descrive una connessione.
type ConnectParams struct {
	Mode       string
	ConfigPath string
	URL        string
	Token      string
	CAFile     string
}

// Open apre il backend descritto. Per il remoto verifica subito server e token.
func (p ConnectParams) Open(ctx context.Context) (backend.Backend, error) {
	switch p.Mode {
	case ModeRemote:
		r, err := backend.NewRemote(backend.RemoteOptions{URL: p.URL, Token: p.Token, CAFile: p.CAFile})
		if err != nil {
			return nil, err
		}
		if _, err := r.Health(ctx); err != nil {
			r.Close()
			return nil, err
		}
		return r, nil
	case ModeLocal, "":
		return backend.OpenLocal(p.ConfigPath)
	}
	return nil, errors.New("modalità di connessione sconosciuta")
}

// ConnectWith apre la connessione in background e, se riesce, la usa.
func (a *App) ConnectWith(p ConnectParams, done func(error)) {
	run := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		be, err := p.Open(ctx)
		a.ui(func() {
			if err == nil {
				a.savePrefs(p)
				a.Connect(be)
			}
			if done != nil {
				done(err)
			}
		})
	}
	if a.Sync {
		run()
		return
	}
	go run()
}

func (a *App) savePrefs(p ConnectParams) {
	a.conn = p
	pr := a.FA.Preferences()
	pr.SetString(prefMode, p.Mode)
	if p.Mode == ModeRemote {
		pr.SetString(prefURL, p.URL)
		pr.SetString(prefCA, p.CAFile)
	} else {
		pr.SetString(prefConfig, p.ConfigPath)
	}
}

// connectDialog chiede come connettersi.
func (a *App) connectDialog() {
	pr := a.FA.Preferences()
	cfgPath := widget.NewEntry()
	cfgPath.SetText(pr.StringWithFallback(prefConfig, config.Path()))
	url := widget.NewEntry()
	url.SetPlaceHolder("https://netdesk.example.lan:8470")
	url.SetText(pr.String(prefURL))
	token := widget.NewPasswordEntry()
	token.SetPlaceHolder("token API (non viene salvato)")
	ca := widget.NewEntry()
	ca.SetPlaceHolder("CA in PEM, facoltativa")
	ca.SetText(pr.String(prefCA))
	var d *modal
	var dlgWin fyne.Window // finestra del dialogo, per le scelte di file
	browse := func(e *widget.Entry) *widget.Button {
		return widget.NewButtonWithIcon("", theme.FolderOpenIcon(), func() {
			a.fileOpen(dlgWin, func(r fyne.URIReadCloser, err error) {
				if err == nil && r != nil {
					e.SetText(r.URI().Path())
					r.Close()
				}
			})
		})
	}
	localBox := widget.NewForm(widget.NewFormItem("Configurazione", container.NewBorder(nil, nil, nil, browse(cfgPath), cfgPath)))
	remoteBox := widget.NewForm(
		widget.NewFormItem("Indirizzo", url),
		widget.NewFormItem("Token", token),
		widget.NewFormItem("CA", container.NewBorder(nil, nil, nil, browse(ca), ca)),
	)
	mode := widget.NewRadioGroup([]string{ModeLocal, ModeRemote}, func(s string) {
		if s == ModeRemote {
			localBox.Hide()
			remoteBox.Show()
		} else {
			remoteBox.Hide()
			localBox.Show()
		}
	})
	mode.Horizontal = true
	mode.Required = true
	mode.SetSelected(pr.StringWithFallback(prefMode, ModeLocal))
	msg := widget.NewLabel("")
	msg.Wrapping = fyne.TextWrapWord
	content := container.NewVBox(mode, localBox, remoteBox, msg)
	connect := widget.NewButtonWithIcon("Connetti", theme.ConfirmIcon(), nil)
	connect.Importance = widget.HighImportance
	connect.OnTapped = func() {
		p := ConnectParams{Mode: mode.Selected, ConfigPath: cfgPath.Text, URL: url.Text, Token: token.Text, CAFile: ca.Text}
		connect.Disable()
		msg.SetText("Connessione in corso…")
		a.ConnectWith(p, func(err error) {
			connect.Enable()
			if err != nil {
				msg.SetText("Errore: " + oneLine(err.Error()))
				return
			}
			d.Hide()
		})
	}
	cancel := widget.NewButton("Annulla", func() { d.Hide() })
	newDB := widget.NewButtonWithIcon("Nuovo database…", theme.ContentAddIcon(), func() {
		d.Hide()
		a.dbWizard()
	})
	d = a.newModal(nil, "Connessione", container.NewBorder(nil, container.NewHBox(newDB, layout.NewSpacer(), cancel, connect), nil, nil, content))
	dlgWin = d.W
	d.Resize(fyne.NewSize(560, 300))
	d.Show()
}

// ShowConnect mostra il dialogo di connessione o, al primo avvio (nessuna
// connessione ricordata e nessuna configurazione), la creazione del database.
func (a *App) ShowConnect() {
	pr := a.FA.Preferences()
	if pr.String(prefMode) == "" && pr.String(prefConfig) == "" {
		if _, err := os.Stat(config.Path()); errors.Is(err, os.ErrNotExist) {
			a.dbWizard()
			return
		}
	}
	a.connectDialog()
}
