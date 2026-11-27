package gui

// Vulnerabilità note: scheda con l'elenco, finestra dei pacchetti di un
// asset, controllo di NetDesk stesso.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/store"
	"netdesk/internal/vuln"
	"netdesk/internal/vulnops"
)

var vulnSevLabels = map[string]string{
	vuln.SevCritical: "critica", vuln.SevHigh: "alta", vuln.SevMedium: "media", vuln.SevLow: "bassa",
	vuln.SevUnknown: "non valutata", vuln.SevNegligible: "trascurabile",
}

// Filtri della scheda.
const (
	vulnShowReported = "reported"
	vulnShowFixable  = "fixable"
	vulnShowAll      = "all"
)

var (
	vulnShowKeys   = []string{vulnShowReported, vulnShowFixable, vulnShowAll}
	vulnShowLabels = map[string]string{vulnShowReported: "Da segnalare", vulnShowFixable: "Con correzione", vulnShowAll: "Tutte"}
)

type vulnsView struct {
	*view
	a      *App
	rows   []store.VulnRow
	show   *widget.Select
	query  *widget.Entry
	info   *widget.Label
	check  *widget.Button
	assetB *widget.Button
}

func vulnColumns(rows *[]store.VulnRow, withAsset bool) []Column {
	r := func(i int) store.VulnRow { return (*rows)[i] }
	cols := []Column{
		{Title: "Gravità", Width: 100, Get: func(i int) string { return label(vulnSevLabels, r(i).Severity) },
			Key: func(i int) string { return fmt.Sprintf("%d", 9-vuln.SeverityRank(r(i).Severity)) }},
		{Title: "CVSS", Width: 60, Get: func(i int) string {
			if r(i).Score > 0 {
				return fmt.Sprintf("%.1f", r(i).Score)
			}
			return ""
		}, Key: func(i int) string { return fmt.Sprintf("%05.1f", 100-r(i).Score) }},
	}
	if withAsset {
		cols = append(cols, Column{Title: "Asset", Width: 170, Get: func(i int) string { return r(i).AssetName }})
	}
	return append(cols,
		Column{Title: "Pacchetto", Width: 170, Get: func(i int) string { return r(i).Package }},
		Column{Title: "Versione", Width: 190, Get: func(i int) string { return r(i).Version }},
		Column{Title: "Correzione", Width: 190, Get: func(i int) string {
			if r(i).Fixed == "" {
				return "nessuna"
			}
			return r(i).Fixed
		}},
		Column{Title: "Identificativo", Width: 190, Get: func(i int) string { return r(i).ID }},
		Column{Title: "CVE", Width: 200, Get: func(i int) string { return strings.Join(r(i).CVEs, " ") }},
		Column{Title: "Descrizione", Width: 320, Get: func(i int) string {
			s := oneLine(r(i).Summary)
			if r(i).Note != "" {
				s += " (" + r(i).Note + ")"
			}
			return s
		}},
		Column{Title: "Rilevata", Width: 140, Get: func(i int) string { return fmtTime(r(i).FirstSeen) },
			Key: func(i int) string { return sortKeyTime(r(i).FirstSeen) }},
	)
}

func newVulnsView(a *App) *vulnsView {
	vv := &vulnsView{a: a}
	t := NewDataTable(vulnColumns(&vv.rows, true))
	t.OnActivate = func(i int) {
		if i >= 0 && i < len(vv.rows) {
			vv.assetB.Enable()
		}
	}
	vv.show = widget.NewSelect(optionLabels(vulnShowKeys, vulnShowLabels, ""), func(string) { vv.reload() })
	vv.show.SetSelected(vulnShowLabels[vulnShowReported])
	vv.query = widget.NewEntry()
	vv.query.SetPlaceHolder("Pacchetto, CVE o asset (Invio)")
	vv.query.OnSubmitted = func(string) { vv.reload() }
	vv.info = widget.NewLabel("")
	vv.info.Truncation = fyne.TextTruncateEllipsis
	vv.assetB = widget.NewButtonWithIcon("Apri asset", theme.DocumentIcon(), func() {
		if i := t.Selected(); i >= 0 && i < len(vv.rows) {
			a.openAsset(vv.rows[i].AssetID)
		}
	})
	vv.assetB.Disable()
	vv.check = a.writeButton("Controlla ora", theme.MediaPlayIcon(), func() { a.checkVulns() })
	selfB := widget.NewButtonWithIcon("Controllo di NetDesk…", theme.InfoIcon(), func() { a.selfCheckDialog() })
	statusB := widget.NewButtonWithIcon("Database…", theme.StorageIcon(), func() { a.vulnStatusDialog() })
	top := container.NewBorder(nil, nil, widget.NewLabel("Mostra"), vv.show, vv.query)
	bar := container.NewHScroll(container.NewHBox(vv.assetB, widget.NewSeparator(), vv.check, selfB, statusB))
	vv.view = &view{title: "Vulnerabilità", icon: theme.ErrorIcon(), table: t, name: "vulnerabilita",
		obj: container.NewBorder(container.NewVBox(top, bar, vv.info), nil, nil, nil, t.Widget())}
	vv.load = func(ctx context.Context, be backend.Backend) (func(), error) {
		show := keyFor(vulnShowKeys, vulnShowLabels, "", vv.show.Selected)
		f := store.VulnFilter{Query: strings.TrimSpace(vv.query.Text), FixableOnly: show == vulnShowFixable}
		rows, err := be.ListVulns(ctx, f)
		if err != nil {
			return nil, err
		}
		if show == vulnShowReported {
			kept := rows[:0]
			for _, r := range rows {
				if r.Reported {
					kept = append(kept, r)
				}
			}
			rows = kept
		}
		st, err := be.VulnStatus(ctx)
		if err != nil {
			return nil, err
		}
		return func() {
			vv.rows = rows
			t.SetLen(len(rows))
			vv.assetB.Disable()
			if a.canWrite() {
				vv.check.Enable()
			} else {
				vv.check.Disable()
			}
			vv.info.SetText(vulnStatusLine(st, len(rows)))
		}, nil
	}
	return vv
}

// vulnStatusLine riassume database e ultimo controllo.
func vulnStatusLine(st *vulnops.Status, n int) string {
	parts := []string{fmt.Sprintf("%d vulnerabilità", n)}
	if len(st.DB) == 0 {
		parts = append(parts, "database vuoto: netdesk vulns update sul server o in locale")
	} else {
		var dbs []string
		for _, d := range st.DB {
			dbs = append(dbs, d.Ecosystem+" del "+d.Updated.Local().Format("2006-01-02"))
		}
		parts = append(parts, "database "+strings.Join(dbs, ", "))
	}
	if len(st.Missing) > 0 {
		parts = append(parts, "mancano "+strings.Join(st.Missing, ", "))
	}
	if st.Stale {
		parts = append(parts, "database da aggiornare")
	}
	if len(st.Checks) > 0 {
		parts = append(parts, "ultimo controllo "+fmtTime(st.Checks[0].CheckedAt))
	} else {
		parts = append(parts, "nessun controllo eseguito")
	}
	return strings.Join(parts, " · ")
}

// checkVulns confronta i pacchetti con il database (locale o del server).
func (a *App) checkVulns() {
	var cs *store.VulnCheckStats
	a.mutate("controllo delle vulnerabilità", func(ctx context.Context, be backend.Backend) error {
		var err error
		cs, err = be.CheckVulns(ctx)
		return err
	}, func() {
		if cs != nil {
			a.lastAction = fmt.Sprintf("controllo: %d asset, %d vulnerabilità (%d con correzione)", cs.Assets, cs.Matches, cs.Fixable)
			if len(cs.MissingDB) > 0 {
				a.lastAction += "; database assente per " + strings.Join(cs.MissingDB, ", ")
			}
			a.setStatus("")
		}
	})
}

// vulnStatusDialog mostra il database locale e lo storico dei controlli.
func (a *App) vulnStatusDialog() {
	a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		st, err := be.VulnStatus(ctx)
		if err != nil {
			return nil, err
		}
		return func() {
			var b strings.Builder
			fmt.Fprintf(&b, "Cartella: %s\n\n", st.Dir)
			if len(st.DB) == 0 {
				b.WriteString("Database vuoto: eseguire \"netdesk vulns update\".\n")
			}
			for _, d := range st.DB {
				fmt.Fprintf(&b, "%s: %d voci, %d pacchetti; scaricato il %s, voce più recente del %s", d.Ecosystem, d.Entries, d.Packages,
					d.Updated.Local().Format("2006-01-02 15:04"), d.Newest.Format("2006-01-02"))
				if d.Abandoned {
					b.WriteString(" (archivio fermo)")
				}
				b.WriteString("\n")
			}
			if len(st.Missing) > 0 {
				fmt.Fprintf(&b, "\nMancano: %s\n", strings.Join(st.Missing, ", "))
			}
			min := st.Policy.MinSeverity
			if min == "" {
				min = vuln.SevLow
			}
			fmt.Fprintf(&b, "\nSoglia: %s; anche senza correzione: %s\n", label(vulnSevLabels, min), map[bool]string{true: "sì", false: "no"}[st.Policy.IncludeUnfixed])
			if len(st.Checks) > 0 {
				b.WriteString("\nUltimi controlli:\n")
				for i, c := range st.Checks {
					if i == 10 {
						break
					}
					fmt.Fprintf(&b, "  %s  %s  %d asset, %d pacchetti, %d vulnerabilità\n", fmtTime(c.CheckedAt), c.Actor, c.Assets, c.Packages, c.Matches)
				}
			}
			l := widget.NewLabel(b.String())
			l.Wrapping = fyne.TextWrapWord
			a.textModal("Database delle vulnerabilità", container.NewVScroll(l), fyne.NewSize(720, 460))
		}, nil
	})
}

// selfCheckDialog controlla gli eseguibili di NetDesk con il database di Go.
func (a *App) selfCheckDialog() {
	a.setStatus("controllo di NetDesk in corso (scarica il database di Go)…")
	a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		res, err := be.VulnSelf(ctx, false)
		if err != nil {
			return nil, err
		}
		return func() {
			a.setStatus("")
			l := widget.NewLabel(selfText(res))
			l.Wrapping = fyne.TextWrapWord
			a.textModal("Vulnerabilità di NetDesk", container.NewVScroll(l), fyne.NewSize(760, 480))
		}, nil
	})
}

func selfText(res *vulnops.SelfResult) string {
	var b strings.Builder
	used := 0
	for _, r := range res.Reports {
		fmt.Fprintf(&b, "%s (%s)\ndatabase %s del %s\n", r.Binary, r.GoVersion, r.DB, r.DBDate)
		if len(r.Findings) == 0 {
			b.WriteString("  nessuna vulnerabilità nota\n\n")
			continue
		}
		for _, f := range r.Findings {
			where := "codice presente ma non usato"
			if f.Called() {
				used++
				where = "usate: " + strings.Join(f.Functions, ", ")
			}
			fix := "nessuna correzione"
			if f.Fixed != "" {
				fix = "corretta in " + f.Fixed
			}
			fmt.Fprintf(&b, "  %s %s — %s\n    %s %s, %s; %s\n", f.ID, strings.Join(f.Aliases, " "), f.Summary, f.Module, f.Version, fix, where)
		}
		b.WriteString("\n")
	}
	for _, e := range res.Errors {
		fmt.Fprintf(&b, "errore: %s\n", e)
	}
	if used > 0 {
		fmt.Fprintf(&b, "%d vulnerabilità riguardano codice usato: aggiornare NetDesk.\n", used)
	}
	fmt.Fprintf(&b, "Controllo del %s.", fmtTime(res.CheckedAt))
	return b.String()
}

// openPackages mostra vulnerabilità, pacchetti e aggiornamenti di un asset.
func (a *App) openPackages(id, name string) {
	a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		pl, err := be.ListPackages(ctx, id)
		if err != nil {
			return nil, err
		}
		vl, err := be.ListVulns(ctx, store.VulnFilter{AssetID: id})
		if err != nil {
			return nil, err
		}
		return func() {
			w := a.FA.NewWindow("Pacchetti · " + oneLine(name))
			w.SetIcon(Icon)
			// Prima quelle da segnalare (di solito con una correzione da installare).
			vrows := vl
			sort.SliceStable(vrows, func(i, j int) bool { return vrows[i].Reported && !vrows[j].Reported })
			reported := 0
			for _, v := range vrows {
				if v.Reported {
					reported++
				}
			}
			vt := NewDataTable(vulnColumns(&vrows, false))
			vt.SetLen(len(vrows))
			pt := NewDataTable([]Column{
				{Title: "Pacchetto", Width: 260, Get: func(i int) string { return pl.Packages[i].Name }},
				{Title: "Arch", Width: 80, Get: func(i int) string { return pl.Packages[i].Arch }},
				{Title: "Versione", Width: 240, Get: func(i int) string { return pl.Packages[i].Version }},
				{Title: "Sorgente", Width: 200, Get: func(i int) string { return pl.Packages[i].Source }},
			})
			pt.SetLen(len(pl.Packages))
			ct := NewDataTable([]Column{
				{Title: "Quando", Width: 150, Get: func(i int) string { return fmtTime(pl.Changes[i].At) },
					Key: func(i int) string { return sortKeyTime(pl.Changes[i].At) }},
				{Title: "Pacchetto", Width: 260, Get: func(i int) string { return strings.TrimPrefix(pl.Changes[i].Field, "package:") }},
				{Title: "Prima", Width: 220, Get: func(i int) string { return pl.Changes[i].Old }},
				{Title: "Dopo", Width: 220, Get: func(i int) string { return pl.Changes[i].New }},
			})
			ct.SetLen(len(pl.Changes))
			head := "Nessun inventario dei pacchetti: serve una sorgente ssh."
			if pl.Seen != nil {
				head = fmt.Sprintf("%d pacchetti · %s · letti il %s da %s", len(pl.Packages), pl.Ecosystem, fmtTime(*pl.Seen), pl.Ref)
				if pl.Ecosystem == "" {
					head += " · distribuzione non supportata per i CVE"
				}
			}
			tabs := container.NewAppTabs(
				container.NewTabItem(fmt.Sprintf("Vulnerabilità (%d da segnalare su %d)", reported, len(vrows)), vt.Widget()),
				container.NewTabItem(fmt.Sprintf("Pacchetti (%d)", len(pl.Packages)), pt.Widget()),
				container.NewTabItem(fmt.Sprintf("Aggiornamenti (%d)", len(pl.Changes)), ct.Widget()),
			)
			w.SetContent(shrinkable(container.NewBorder(widget.NewLabel(head), nil, nil, nil, tabs), mainMinCap))
			w.Resize(fyne.NewSize(1100, 620))
			w.Show()
			fitScreen(w)
		}, nil
	})
}

// vulnCard è la casella del riepilogo sulle vulnerabilità.
func vulnCard(a *App, s *store.Summary, card func(int, string, func()) fyne.CanvasObject, grid func(...fyne.CanvasObject) *fyne.Container) fyne.CanvasObject {
	goTo := func() { a.showTab("Vulnerabilità") }
	sub := "nessun controllo eseguito"
	if s.LastVulnCheck != nil {
		sub = "ultimo controllo " + fmtTime(*s.LastVulnCheck)
	}
	if s.PackagesAssets == 0 {
		l := widget.NewLabel("Nessun inventario dei pacchetti: aggiungere una sorgente ssh (Guida, F1).")
		l.Wrapping = fyne.TextWrapWord
		return widget.NewCard("Vulnerabilità note", "", l)
	}
	return widget.NewCard("Vulnerabilità note", sub, grid(
		card(s.VulnsBySev[store.SeverityCritical], "pacchetti critici", goTo),
		card(s.VulnsBySev[store.SeverityWarning], "pacchetti gravi", goTo),
		card(s.VulnsBySev[store.SeverityInfo], "altri pacchetti", goTo),
		card(s.AssetsVulnerable, "asset coinvolti", goTo),
		card(s.PackagesAssets, "asset con inventario", func() { a.showTab("Inventario") }),
	))
}

func (vv *vulnsView) reload() {
	if vv.view != nil && vv.a.be != nil {
		vv.a.refresh(vv.view)
	}
}
