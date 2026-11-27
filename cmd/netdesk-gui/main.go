// netdesk-gui è l'interfaccia grafica nativa di NetDesk: non richiede un
// browser. Legge il database in locale (stesso file di configurazione di
// netdesk) o un server netdesk serve in remoto.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"fyne.io/fyne/v2/app"

	"netdesk/internal/gui"
	"netdesk/internal/version"
)

const usage = `%s

Uso: netdesk-gui [opzioni]

Senza opzioni chiede come connettersi (ricorda l'ultima scelta, mai il token).

  -c file.yaml       apre direttamente il database della configurazione locale
  -url URL           si collega a un server netdesk serve (https consigliato)
  -token-file file   file con il token API (permessi 0600); in alternativa la
                     variabile NETDESK_TOKEN. Il token non si passa in riga di
                     comando perché sarebbe visibile ad altri utenti.
  -ca file.pem       CA aggiuntiva per il certificato del server
  -version           mostra la versione

Report bugs to: %s
`

func main() {
	cfg := flag.String("c", "", "file di configurazione locale")
	url := flag.String("url", "", "indirizzo del server remoto")
	tokenFile := flag.String("token-file", "", "file con il token API")
	ca := flag.String("ca", "", "CA aggiuntiva in PEM")
	showVersion := flag.Bool("version", false, "mostra la versione")
	flag.Usage = func() { fmt.Fprintf(os.Stderr, usage, version.Banner(), version.Author) }
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Banner())
		return
	}
	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *cfg != "" && *url != "" {
		fmt.Fprintln(os.Stderr, "netdesk-gui: -c e -url sono alternativi")
		os.Exit(2)
	}
	token, err := readToken(*tokenFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "netdesk-gui:", err)
		os.Exit(1)
	}

	fa := app.NewWithID("io.netdesk.gui")
	fa.SetIcon(gui.Icon)
	// X11 o Wayland nativo: prima che GLFW parta con la prima finestra.
	platform := gui.ChoosePlatform(fa)
	gui.RealDisplay = true
	a := gui.NewApp(fa)
	a.Platform = platform
	a.W.Show()
	gui.FitScreen(a.W)
	switch {
	case *url != "":
		a.ConnectWith(gui.ConnectParams{Mode: gui.ModeRemote, URL: *url, Token: token, CAFile: *ca}, func(err error) {
			if err != nil {
				a.ShowError(err)
			}
		})
	case *cfg != "":
		a.ConnectWith(gui.ConnectParams{Mode: gui.ModeLocal, ConfigPath: *cfg}, func(err error) {
			if err != nil {
				a.ShowError(err)
			}
		})
	default:
		a.ShowConnect()
	}
	fa.Run()
}

// readToken legge il token da file (rifiutando un file leggibile da altri)
// o da NETDESK_TOKEN.
func readToken(path string) (string, error) {
	if path == "" {
		return strings.TrimSpace(os.Getenv("NETDESK_TOKEN")), nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s è leggibile da altri utenti (%v): chmod 600", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("%s è vuoto", path)
	}
	return t, nil
}
