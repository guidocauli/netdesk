package gui

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"netdesk/internal/backend"
	"netdesk/internal/store"
	"netdesk/internal/version"
)

// openAsset apre (o porta in primo piano) la finestra di un asset.
func (a *App) openAsset(id string) {
	if id == "" {
		return
	}
	if w, ok := a.assetWins[id]; ok {
		w.RequestFocus()
		return
	}
	a.load(func(ctx context.Context, be backend.Backend) (func(), error) {
		d, err := be.GetAsset(ctx, id)
		if err != nil {
			return nil, err
		}
		return func() {
			if w, ok := a.assetWins[id]; ok { // aperta da un altro clic nel frattempo
				w.RequestFocus()
				return
			}
			w := a.FA.NewWindow(assetWinTitle(d))
			w.SetIcon(Icon)
			w.SetContent(shrinkable(assetDetailContent(a, d, false), mainMinCap))
			w.Resize(fyne.NewSize(900, 620))
			w.SetOnClosed(func() { delete(a.assetWins, id) })
			a.assetWins[id] = w
			w.Show()
			fitScreen(w)
		}, nil
	})
}

func assetWinTitle(d *store.AssetDetail) string {
	return version.Name + " — " + ellipsize(oneLine(d.Name), 80)
}

// AssetWindows restituisce il numero di schede aperte (per i test).
func (a *App) AssetWindows() int { return len(a.assetWins) }

// assetDetailContent costruisce la scheda di un asset. Con panel vero è il
// pannello dell'inventario (con il pulsante per aprirla in una finestra).
func assetDetailContent(a *App, d *store.AssetDetail, panel bool) fyne.CanvasObject {
	title := widget.NewLabelWithStyle(oneLine(d.Name), fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	title.Truncation = fyne.TextTruncateEllipsis
	var head fyne.CanvasObject = title
	if panel {
		head = container.NewBorder(nil, nil, nil,
			widget.NewButtonWithIcon("Finestra", theme.ViewFullScreenIcon(), func() { a.openAsset(d.ID) }), title)
	}

	general := widget.NewForm()
	add := func(k, v string) {
		if v == "" {
			return
		}
		l := widget.NewLabel(v)
		l.Wrapping = fyne.TextWrapWord
		general.Append(k, l)
	}
	add("Tipo", label(kindLabels, d.Kind))
	add("Stato", label(statusLabels, d.Status))
	if d.NameLocked {
		add("Nome", "scelto a mano (le scansioni non lo cambiano)")
	}
	add("Proprietario", d.Owner)
	if d.Notes != "" {
		l := widget.NewLabel(d.Notes) // testo semplice: niente markup
		l.Wrapping = fyne.TextWrapWord
		general.Append("Note", l)
	}
	add("Sistema operativo", d.OS)
	add("Indirizzi", strings.Join(d.IPs, ", "))
	if d.HostedOn != "" {
		if d.HostedOnID != "" {
			general.Append("Ospitato su", widget.NewButton(oneLine(d.HostedOn), func() { a.openAsset(d.HostedOnID) }))
		} else {
			add("Ospitato su", d.HostedOn)
		}
	}
	add("UUID VM", d.VMUUID)
	add("Ultimo visto", fmtTime(d.LastSeen))
	add("Incongruenze aperte", itoa0(d.Findings))
	if d.PackagesSeen != nil || d.Vulns > 0 {
		txt := fmt.Sprintf("%d pacchetti", d.Packages)
		if d.Vulns > 0 {
			txt = fmt.Sprintf("%d pacchetti vulnerabili su %d", d.Vulns, d.Packages)
			switch d.VulnsCritical {
			case 0:
			case 1:
				txt += ", 1 critico"
			default:
				txt += fmt.Sprintf(", %d critici", d.VulnsCritical)
			}
		}
		general.Append("Vulnerabilità", widget.NewButtonWithIcon(txt, theme.ErrorIcon(), func() { a.openPackages(d.ID, d.Name) }))
	}
	add("Riferimenti", strings.Join(d.Refs, "\n"))
	if len(d.Guests) > 0 {
		add(fmt.Sprintf("VM ospitate (%d)", len(d.Guests)), strings.Join(d.Guests, ", "))
	}
	if len(d.MLAG) > 0 {
		var parts []string
		for _, k := range []string{"domain", "state", "peer", "peer_link"} {
			if v := d.MLAG[k]; v != "" {
				parts = append(parts, k+": "+v)
			}
		}
		add("MLAG", strings.Join(parts, "\n"))
	}
	add("ID", d.ID)

	tabs := container.NewAppTabs(container.NewTabItem("Generale", container.NewVScroll(general)))

	ifs := d.Interfaces
	if len(ifs) > 0 {
		t := NewDataTable([]Column{
			{Title: "Nome", Width: 110, Get: func(i int) string { return ifs[i].Name }},
			{Title: "MAC", Width: 140, Get: func(i int) string { return ifs[i].MAC }},
			{Title: "Tipo", Width: 80, Get: func(i int) string { return ifs[i].Kind }},
			{Title: "Padre", Width: 80, Get: func(i int) string { return ifs[i].Parent }},
			{Title: "IP", Width: 240, Get: func(i int) string { return strings.Join(ifs[i].IPs, ", ") },
				Key: func(i int) string { return first(ifs[i].IPs) }},
			{Title: "VLAN", Width: 160, Get: func(i int) string { return strings.Join(ifs[i].VLANs, ", ") }},
		})
		t.SetLen(len(ifs))
		tabs.Append(container.NewTabItem(fmt.Sprintf("Interfacce (%d)", len(ifs)), t.Widget()))
	}
	if svcs := d.Services; len(svcs) > 0 {
		t := NewDataTable([]Column{
			{Title: "Porta", Width: 70, Get: func(i int) string { return strconv.Itoa(svcs[i].Port) }},
			{Title: "Proto", Width: 60, Get: func(i int) string { return svcs[i].Proto }},
			{Title: "Stato", Width: 80, Get: func(i int) string { return svcs[i].State }},
			{Title: "Prodotto", Width: 180, Get: func(i int) string { return svcs[i].Product }},
			{Title: "Versione", Width: 140, Get: func(i int) string { return svcs[i].Version }},
			{Title: "Indirizzo", Width: 160, Get: func(i int) string { return svcs[i].Address }},
		})
		t.SetLen(len(svcs))
		tabs.Append(container.NewTabItem(fmt.Sprintf("Servizi (%d)", len(svcs)), t.Widget()))
	}
	if links := d.Links; len(links) > 0 {
		t := NewDataTable([]Column{
			{Title: "Porta locale", Width: 110, Get: func(i int) string { return localPort(d, links[i]) }},
			{Title: "Altro capo", Width: 200, Get: func(i int) string { return otherEnd(d, links[i]) }},
			{Title: "Porta remota", Width: 110, Get: func(i int) string { return remotePort(d, links[i]) }},
			{Title: "Metodo", Width: 100, Get: func(i int) string { return label(methodLabels, links[i].Method) }},
			{Title: "VLAN", Width: 60, Get: func(i int) string { return itoa0(links[i].VLAN) }},
		})
		t.OnActivate = func(i int) {
			l := links[i]
			other := l.RemoteID
			if l.RemoteID == d.ID {
				other = l.LocalID
			}
			if other != "" && other != d.ID {
				a.openAsset(other)
			}
		}
		t.SetLen(len(links))
		tabs.Append(container.NewTabItem(fmt.Sprintf("Collegamenti (%d)", len(links)), t.Widget()))
	}
	if dirs := d.Directory; len(dirs) > 0 {
		t := NewDataTable([]Column{
			{Title: "Directory", Width: 120, Get: func(i int) string { return dirs[i].Directory }},
			{Title: "DN", Width: 380, Get: func(i int) string { return dirs[i].DN }},
			{Title: "SO", Width: 140, Get: func(i int) string { return dirs[i].OS }},
			{Title: "Abilitato", Width: 80, Get: func(i int) string {
				if dirs[i].Enabled == nil {
					return ""
				}
				if *dirs[i].Enabled {
					return "sì"
				}
				return "no"
			}},
		})
		t.SetLen(len(dirs))
		tabs.Append(container.NewTabItem("Directory", t.Widget()))
	}
	if fs := d.FindingList; len(fs) > 0 {
		t := NewDataTable([]Column{
			{Title: "Gravità", Width: 80, Get: func(i int) string { return label(sevLabels, fs[i].Severity) }},
			{Title: "Regola", Width: 170, Get: func(i int) string { return fs[i].Rule }},
			{Title: "Descrizione", Width: 260, Get: func(i int) string { return fs[i].Description }},
			{Title: "Dettaglio", Width: 260, Get: func(i int) string { return detailText(fs[i].Detail) }},
			{Title: "Accettazione", Width: 200, Get: func(i int) string { return ackText(fs[i]) }},
			{Title: "Aperta", Width: 140, Get: func(i int) string { return fmtTime(fs[i].OpenedAt) }},
		})
		t.SetLen(len(fs))
		tabs.Append(container.NewTabItem(fmt.Sprintf("Incongruenze (%d)", len(fs)), t.Widget()))
	}
	if len(d.VLANs) > 0 || len(d.VNIs) > 0 {
		var lines []string
		for _, v := range d.VLANs {
			s := strconv.Itoa(v.ID)
			if v.Name != "" {
				s += " " + v.Name
			}
			lines = append(lines, "VLAN "+s)
		}
		for _, v := range d.VNIs {
			s := fmt.Sprintf("VNI %d", v.VNI)
			if v.VLAN > 0 {
				s += fmt.Sprintf(" → VLAN %d", v.VLAN)
			}
			if v.VRF != "" {
				s += " VRF " + v.VRF
			}
			if len(v.RemoteVTEPs) > 0 {
				s += " · VTEP remoti " + strings.Join(v.RemoteVTEPs, ", ")
			}
			lines = append(lines, s)
		}
		l := widget.NewLabel(oneLineEach(lines))
		tabs.Append(container.NewTabItem("VLAN/VXLAN", container.NewVScroll(l)))
	}
	if ch := d.Changes; len(ch) > 0 {
		t := NewDataTable([]Column{
			{Title: "Quando", Width: 140, Get: func(i int) string { return fmtTime(ch[i].At) },
				Key: func(i int) string { return sortKeyTime(ch[i].At) }},
			{Title: "Campo", Width: 120, Get: func(i int) string { return ch[i].Field }},
			{Title: "Prima", Width: 220, Get: func(i int) string { return ch[i].Old }},
			{Title: "Dopo", Width: 220, Get: func(i int) string { return ch[i].New }},
		})
		t.SetLen(len(ch))
		tabs.Append(container.NewTabItem(fmt.Sprintf("Modifiche (%d)", len(ch)), t.Widget()))
	}
	return container.NewBorder(container.NewVBox(head, assetActions(a, d)), nil, nil, nil, tabs)
}

// oneLineEach tiene ogni voce su una riga sua.
func oneLineEach(lines []string) string {
	for i, l := range lines {
		lines[i] = oneLine(l)
	}
	return strings.Join(lines, "\n")
}

// Per un collegamento visto dalla scheda: l'asset può essere da entrambi i lati.
func localPort(d *store.AssetDetail, l store.LinkRow) string {
	if l.RemoteID == d.ID && l.LocalID != d.ID {
		return l.RemotePort
	}
	return l.LocalPort
}

func remotePort(d *store.AssetDetail, l store.LinkRow) string {
	if l.RemoteID == d.ID && l.LocalID != d.ID {
		return l.LocalPort
	}
	return l.RemotePort
}

func otherEnd(d *store.AssetDetail, l store.LinkRow) string {
	if l.RemoteID == d.ID && l.LocalID != d.ID {
		return l.LocalAsset
	}
	return l.RemoteAsset
}
