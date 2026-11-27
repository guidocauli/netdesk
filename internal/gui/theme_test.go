package gui

import (
	"testing"

	"fyne.io/fyne/v2/theme"
)

func TestThemeNoBlur(t *testing.T) {
	a := newTestApp(t)
	th := a.FA.Settings().Theme()
	if th.Size(theme.SizeNameModalBlurRadius) != 0 {
		t.Error("lo sfondo dei dialoghi è ancora sfocato")
	}
	if th.Size(theme.SizeNamePadding) != theme.DefaultTheme().Size(theme.SizeNamePadding) {
		t.Error("il tema cambia altre misure")
	}
}
