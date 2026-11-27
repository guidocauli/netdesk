package gui

// Tema di NetDesk: quello predefinito di Fyne senza la sfocatura dello
// sfondo dei dialoghi. Finestre e schede restano nitide anche quando non
// hanno il focus (dietro un dialogo, una conferma, un menu).
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

type netdeskTheme struct{ fyne.Theme }

// Theme restituisce il tema dell'applicazione.
func Theme() fyne.Theme { return netdeskTheme{theme.DefaultTheme()} }

func (t netdeskTheme) Size(n fyne.ThemeSizeName) float32 {
	if n == theme.SizeNameModalBlurRadius {
		return 0
	}
	return t.Theme.Size(n)
}

func (t netdeskTheme) Color(n fyne.ThemeColorName, v fyne.ThemeVariant) color.Color {
	return t.Theme.Color(n, v)
}
