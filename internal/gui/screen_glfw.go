//go:build (linux || freebsd || openbsd || netbsd || windows || darwin) && !android && !ios && !wasm && cgo

package gui

// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"fyne.io/fyne/v2"
	"github.com/go-gl/glfw/v3.4/glfw"
)

// screenRoom è lo spazio utile dello schermo principale, nelle unità di una
// tela con scala canvasScale; zero se non si sa. Va chiamata dal thread
// principale, con GLFW avviato.
func screenRoom(canvasScale float32) fyne.Size {
	m := glfw.GetPrimaryMonitor()
	if m == nil || canvasScale <= 0 {
		return fyne.Size{}
	}
	_, _, w, h := m.GetWorkarea()
	if w <= 0 || h <= 0 {
		return fyne.Size{}
	}
	perUnit := canvasScale // X11, Windows: coordinate in pixel
	if glfw.GetPlatform() == glfw.PlatformWayland || glfw.GetPlatform() == glfw.PlatformCocoa {
		// Wayland e macOS: coordinate logiche, la scala dell'uscita è a parte.
		if cs, _ := m.GetContentScale(); cs > 0 {
			perUnit = canvasScale / cs
		}
	}
	if perUnit <= 0 {
		return fyne.Size{}
	}
	return fyne.NewSize(float32(w)/perUnit, float32(h)/perUnit)
}

// DisplayServer dice su che cosa gira la GUI (per le informazioni).
func DisplayServer() string {
	if !RealDisplay {
		return ""
	}
	switch glfw.GetPlatform() {
	case glfw.PlatformWayland:
		return "Wayland nativo"
	case glfw.PlatformX11:
		return "X11"
	case glfw.PlatformWin32:
		return "Windows"
	case glfw.PlatformCocoa:
		return "macOS"
	}
	return ""
}
