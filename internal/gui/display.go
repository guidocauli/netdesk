package gui

// Sistema grafico (X11 o Wayland nativo) e dimensioni delle finestre, anche
// sui compositor a tiling (niri, Hyprland, sway, river...), dove la
// dimensione delle finestre la decide il compositor.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
)

// Scelte del sistema grafico (preferenza display.platform).
const (
	PlatformAuto    = ""
	PlatformWayland = "wayland"
	PlatformX11     = "x11"
	prefPlatform    = "display.platform"
	prefWinW        = "window.width"
	prefWinH        = "window.height"
)

// userFynePlatform è FYNE_PLATFORM impostata da chi avvia il programma.
var userFynePlatform string

// RealDisplay vale true quando la GUI gira su uno schermo vero (non nei
// test): solo allora si interroga GLFW sullo schermo.
var RealDisplay bool

// unixDesktop: X11 e Wayland esistono solo qui.
func unixDesktop() bool {
	switch runtime.GOOS {
	case "linux", "freebsd", "openbsd", "netbsd":
		return true
	}
	return false
}

// TilingWM restituisce il nome del gestore di finestre a tiling in uso, o
// "" se non lo è (o non si riconosce).
func TilingWM() string {
	if !unixDesktop() {
		return ""
	}
	switch {
	case os.Getenv("NIRI_SOCKET") != "":
		return "niri"
	case os.Getenv("HYPRLAND_INSTANCE_SIGNATURE") != "":
		return "Hyprland"
	case os.Getenv("SWAYSOCK") != "":
		return "sway"
	case os.Getenv("I3SOCK") != "":
		return "i3"
	}
	known := []string{"niri", "Hyprland", "sway", "river", "dwl", "qtile", "i3", "bspwm", "xmonad", "dwm", "herbstluftwm", "awesome", "leftwm", "jay", "cosmic-comp"}
	for _, env := range []string{"XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP", "DESKTOP_SESSION"} {
		for _, d := range strings.FieldsFunc(os.Getenv(env), func(r rune) bool { return r == ':' || r == ';' }) {
			for _, k := range known {
				if strings.EqualFold(d, k) {
					return k
				}
			}
		}
	}
	return ""
}

// ChoosePlatform decide fra X11 e Wayland nativo prima che parta GLFW (va
// chiamata dopo app.NewWithID e prima di creare la prima finestra).
// FYNE_PLATFORM vince sempre; poi la preferenza salvata; in automatico i
// compositor Wayland a tiling hanno Wayland nativo (Fyne da solo passerebbe
// a X11 dove il compositor non offre decorazioni lato server, come
// Hyprland). Restituisce la scelta fatta, da mostrare, o "".
func ChoosePlatform(fa fyne.App) string {
	if !unixDesktop() {
		return ""
	}
	if v := os.Getenv("FYNE_PLATFORM"); v == PlatformX11 || v == PlatformWayland {
		userFynePlatform = v // la scelta nel menu non può superarla
		return v + " (FYNE_PLATFORM)"
	}
	pref := fa.Preferences().String(prefPlatform)
	wl := os.Getenv("WAYLAND_DISPLAY") != ""
	switch {
	case pref == PlatformX11 && os.Getenv("DISPLAY") != "":
		os.Setenv("FYNE_PLATFORM", PlatformX11)
		return PlatformX11 + " (scelto nelle preferenze)"
	case pref == PlatformWayland && wl:
		os.Setenv("FYNE_PLATFORM", PlatformWayland)
		return PlatformWayland + " (scelto nelle preferenze)"
	case pref == PlatformAuto && wl && TilingWM() != "":
		os.Setenv("FYNE_PLATFORM", PlatformWayland)
		return PlatformWayland + " (" + TilingWM() + ")"
	case wl:
		return "automatico (sessione Wayland)"
	}
	return ""
}

// minCap lascia stringere una finestra sotto la dimensione minima del suo
// contenuto (che allora viene tagliato): un compositor a tiling dà alla
// finestra la dimensione del riquadro, e una minima più grande del
// riquadro rompe la disposizione.
type minCap struct{ max fyne.Size }

func (l minCap) Layout(objs []fyne.CanvasObject, s fyne.Size) {
	for _, o := range objs {
		o.Move(fyne.NewPos(0, 0))
		o.Resize(s.Max(o.MinSize().Min(l.max)))
	}
}

func (l minCap) MinSize(objs []fyne.CanvasObject) fyne.Size {
	var m fyne.Size
	for _, o := range objs {
		m = m.Max(o.MinSize())
	}
	return m.Min(l.max)
}

// shrinkable avvolge il contenuto di una finestra: la sua dimensione minima
// non supera max.
func shrinkable(o fyne.CanvasObject, max fyne.Size) fyne.CanvasObject {
	return container.New(minCap{max: max}, o)
}

// Dimensioni minime massime: la finestra principale e i dialoghi entrano
// in una colonna stretta.
var (
	mainMinCap   = fyne.NewSize(420, 300)
	dialogMinCap = fyne.NewSize(360, 220)
)

// fitScreen riduce una finestra più grande dello schermo, una volta
// mostrata (si conosce la scala della sua tela): un compositor Wayland non
// rimpicciolisce una finestra più grande dell'uscita, la taglia.
func fitScreen(w fyne.Window) {
	if !RealDisplay {
		return
	}
	room := screenRoom(w.Canvas().Scale())
	s := w.Canvas().Size()
	if os.Getenv("NETDESK_DEBUG_DISPLAY") != "" {
		fmt.Fprintf(os.Stderr, "display: %s, scala %.2f, schermo utile %v, finestra %q %v\n",
			DisplayServer(), w.Canvas().Scale(), room, w.Title(), s)
	}
	if room.Width <= 0 || room.Height <= 0 {
		return
	}
	max := fyne.NewSize(room.Width*0.96, room.Height*0.94)
	if s.Width > max.Width || s.Height > max.Height {
		w.Resize(s.Min(max))
	}
}

// startSize è la dimensione chiesta all'avvio per la finestra principale:
// quella dell'ultima sessione; su un compositor a tiling decide lui (si
// chiede solo quella predefinita, come suggerimento).
func startSize(p fyne.Preferences) fyne.Size {
	w, h := float32(p.Float(prefWinW)), float32(p.Float(prefWinH))
	if w < 640 || h < 400 || TilingWM() != "" {
		w, h = 1280, 800
	}
	return fyne.NewSize(w, h)
}

// rememberSize salva la dimensione della finestra principale (non su un
// compositor a tiling: la dimensione del riquadro non dice nulla del
// prossimo avvio).
func rememberSize(p fyne.Preferences, w fyne.Window) {
	if TilingWM() != "" {
		return
	}
	s := w.Canvas().Size()
	if s.Width >= 640 && s.Height >= 400 {
		p.SetFloat(prefWinW, float64(s.Width))
		p.SetFloat(prefWinH, float64(s.Height))
	}
}

// FitScreen riduce la finestra se è più grande dello schermo (vedi fitScreen).
func FitScreen(w fyne.Window) { fitScreen(w) }
