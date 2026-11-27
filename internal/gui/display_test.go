package gui

import (
	"os"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/test"
)

// cleanWMEnv toglie le variabili che rivelano il gestore di finestre.
func cleanWMEnv(t *testing.T) {
	for _, v := range []string{"NIRI_SOCKET", "HYPRLAND_INSTANCE_SIGNATURE", "SWAYSOCK", "I3SOCK", "XDG_CURRENT_DESKTOP",
		"XDG_SESSION_DESKTOP", "DESKTOP_SESSION", "WAYLAND_DISPLAY", "DISPLAY", "FYNE_PLATFORM"} {
		t.Setenv(v, "")
		os.Unsetenv(v)
	}
	userFynePlatform = ""
}

func TestTilingWM(t *testing.T) {
	cleanWMEnv(t)
	if TilingWM() != "" {
		t.Fatal("tiling senza variabili")
	}
	for env, want := range map[[2]string]string{
		{"NIRI_SOCKET", "/run/user/1000/niri.sock"}: "niri",
		{"HYPRLAND_INSTANCE_SIGNATURE", "abc"}:      "Hyprland",
		{"XDG_CURRENT_DESKTOP", "river"}:            "river",
		{"XDG_CURRENT_DESKTOP", "sway:wlroots"}:     "sway",
		{"XDG_CURRENT_DESKTOP", "GNOME"}:            "",
		{"XDG_CURRENT_DESKTOP", "KDE"}:              "",
		{"DESKTOP_SESSION", "hyprland"}:             "Hyprland",
	} {
		cleanWMEnv(t)
		t.Setenv(env[0], env[1])
		if got := TilingWM(); got != want {
			t.Errorf("%s=%s: %q, atteso %q", env[0], env[1], got, want)
		}
	}
}

func TestChoosePlatform(t *testing.T) {
	a := test.NewTempApp(t)
	p := a.Preferences()
	cases := []struct {
		name, pref string
		env        map[string]string
		wantEnv    string // FYNE_PLATFORM dopo la scelta
		wantText   string
	}{
		{"x11 puro", "", map[string]string{"DISPLAY": ":0"}, "", ""},
		{"gnome wayland", "", map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0", "XDG_CURRENT_DESKTOP": "GNOME"}, "", "automatico"},
		{"niri", "", map[string]string{"WAYLAND_DISPLAY": "wayland-1", "DISPLAY": ":0", "NIRI_SOCKET": "/x"}, "wayland", "wayland (niri)"},
		{"hyprland", "", map[string]string{"WAYLAND_DISPLAY": "wayland-1", "HYPRLAND_INSTANCE_SIGNATURE": "x"}, "wayland", "Hyprland"},
		{"preferenza x11 su niri", "x11", map[string]string{"WAYLAND_DISPLAY": "wayland-1", "DISPLAY": ":0", "NIRI_SOCKET": "/x"}, "x11", "preferenze"},
		{"preferenza x11 senza XWayland", "x11", map[string]string{"WAYLAND_DISPLAY": "wayland-1"}, "", "automatico"},
		{"preferenza wayland su gnome", "wayland", map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"}, "wayland", "preferenze"},
		{"preferenza wayland su X11", "wayland", map[string]string{"DISPLAY": ":0"}, "", ""},
		{"FYNE_PLATFORM vince", "wayland", map[string]string{"WAYLAND_DISPLAY": "w", "DISPLAY": ":0", "FYNE_PLATFORM": "x11"}, "x11", "FYNE_PLATFORM"},
	}
	for _, c := range cases {
		cleanWMEnv(t)
		for k, v := range c.env {
			t.Setenv(k, v)
		}
		p.SetString(prefPlatform, c.pref)
		got := ChoosePlatform(a)
		if os.Getenv("FYNE_PLATFORM") != c.wantEnv || (c.wantText == "" && got != "") || !strings.Contains(got, c.wantText) {
			t.Errorf("%s: %q, FYNE_PLATFORM=%q", c.name, got, os.Getenv("FYNE_PLATFORM"))
		}
	}
	if userFynePlatform != "x11" {
		t.Error("FYNE_PLATFORM dell'utente non ricordata")
	}
	cleanWMEnv(t)
}

func TestShrinkable(t *testing.T) {
	big := canvas.NewRectangle(nil)
	big.SetMinSize(fyne.NewSize(900, 700))
	s := shrinkable(big, mainMinCap)
	if s.MinSize() != mainMinCap {
		t.Fatalf("minima %v", s.MinSize())
	}
	// Finestra stretta: il contenuto resta alla dimensione massima ammessa e
	// viene tagliato; finestra larga: il contenuto la riempie.
	s.Resize(fyne.NewSize(500, 350))
	if big.Size() != fyne.NewSize(500, 350).Max(mainMinCap) {
		t.Errorf("stretta: %v", big.Size())
	}
	s.Resize(fyne.NewSize(1200, 900))
	if big.Size() != fyne.NewSize(1200, 900) {
		t.Errorf("larga: %v", big.Size())
	}
	small := canvas.NewRectangle(nil)
	small.SetMinSize(fyne.NewSize(100, 50))
	if shrinkable(small, mainMinCap).MinSize() != fyne.NewSize(100, 50) {
		t.Error("minima piccola cambiata")
	}
}

func TestWindowSizes(t *testing.T) {
	cleanWMEnv(t)
	cfgPath, _, _ := opsEnv(t)
	a := newTestApp(t)
	connectLocal(t, a, cfgPath)
	if m := a.W.Content().MinSize(); m.Width > mainMinCap.Width || m.Height > mainMinCap.Height {
		t.Errorf("finestra principale: minima %v", m)
	}
	si, _ := a.be.Sources(t.Context())
	w := a.showScanDialog(si, nil)
	if m := w.m.W.Content().MinSize(); m.Width > dialogMinCap.Width || m.Height > dialogMinCap.Height {
		t.Errorf("dialogo: minima %v", m)
	}
	// Dimensione ricordata fuori dal tiling, ignorata nel tiling.
	p := a.FA.Preferences()
	a.W.Resize(fyne.NewSize(1000, 700))
	rememberSize(p, a.W)
	if s := startSize(p); s != fyne.NewSize(1000, 700) {
		t.Errorf("ripristino: %v", s)
	}
	t.Setenv("NIRI_SOCKET", "/x")
	a.W.Resize(fyne.NewSize(700, 900))
	rememberSize(p, a.W)
	if s := startSize(p); s != fyne.NewSize(1280, 800) {
		t.Errorf("tiling: %v", s)
	}
	if p.Float(prefWinW) != 1000 {
		t.Error("dimensione del riquadro salvata nel tiling")
	}
	// Menu del sistema grafico: la scelta salvata è spuntata.
	a.setPlatform(PlatformWayland)
	if !a.menu.items["Sistema grafico: Wayland nativo"].Checked || a.menu.items["Sistema grafico: Automatico"].Checked {
		t.Error("spunta del sistema grafico")
	}
	if p.String(prefPlatform) != PlatformWayland {
		t.Error("preferenza non salvata")
	}
	cleanWMEnv(t)
}
