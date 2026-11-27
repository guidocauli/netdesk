//go:build !((linux || freebsd || openbsd || netbsd || windows || darwin) && !android && !ios && !wasm && cgo)

package gui

// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import "fyne.io/fyne/v2"

func screenRoom(float32) fyne.Size { return fyne.Size{} }

// DisplayServer dice su che cosa gira la GUI (per le informazioni).
func DisplayServer() string { return "" }
