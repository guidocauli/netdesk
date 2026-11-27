// Package version contiene nome, versione e credits di NetDesk.
package version

const (
	Name    = "NetDesk"
	Version = "0.6.0-dev"
	Author  = "Guido Cauli <guido.cauli@gmail.com>"
)

// Banner è la riga mostrata da "netdesk version" e nell'help.
func Banner() string { return Name + " " + Version + " - " + Author }
