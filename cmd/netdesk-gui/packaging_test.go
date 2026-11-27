package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"regexp"
	"strings"
	"testing"
)

// I file di pacchettizzazione devono restare coerenti con il programma.

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile("../../" + p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPackagingConsistent(t *testing.T) {
	main := read(t, "cmd/netdesk-gui/main.go")
	m := regexp.MustCompile(`app\.NewWithID\("([^"]+)"\)`).FindStringSubmatch(main)
	if m == nil {
		t.Fatal("ID dell'applicazione non trovato")
	}
	appID := m[1]
	// Su Wayland l'icona si associa alla finestra tramite l'ID: il file
	// .desktop deve chiamarsi come l'ID.
	desktop := read(t, "packaging/linux/"+appID+".desktop")
	for _, want := range []string{"Exec=netdesk-gui\n", "Icon=netdesk\n", "StartupWMClass=NetDesk\n", "Type=Application\n"} {
		if !strings.Contains(desktop, want) {
			t.Errorf(".desktop senza %q", strings.TrimSpace(want))
		}
	}
	plist := read(t, "packaging/macos/Info.plist.in")
	if !strings.Contains(plist, "<string>"+appID+"</string>") || !strings.Contains(plist, "<string>netdesk-gui</string>") ||
		!strings.Contains(plist, "<string>netdesk.icns</string>") {
		t.Error("Info.plist incoerente con l'ID, l'eseguibile o l'icona")
	}
	nsi := read(t, "packaging/windows/netdesk.nsi")
	for _, f := range []string{"netdesk-gui.exe", "netdesk.exe", "netdesk.ico", "uninstall.exe"} {
		if !strings.Contains(nsi, `File "${SRCDIR}\`+f+`"`) && f != "uninstall.exe" {
			t.Errorf("NSIS non installa %s", f)
		}
		if !strings.Contains(nsi, `Delete "$INSTDIR\`+f+`"`) {
			t.Errorf("NSIS non rimuove %s", f)
		}
	}
	if strings.Contains(nsi, "RMDir /r") {
		t.Error("NSIS: niente cancellazioni ricorsive della cartella scelta dall'utente")
	}
	svc := read(t, "packaging/linux/netdesk.service")
	if !strings.Contains(svc, "User=netdesk") || !strings.Contains(svc, "@BINDIR@/netdesk -c /etc/netdesk/netdesk.yaml serve") {
		t.Error("servizio systemd incoerente")
	}
	vs := read(t, "packaging/linux/netdesk-vulns.service")
	for _, want := range []string{"User=netdesk", "Type=oneshot", "@BINDIR@/netdesk -c /etc/netdesk/netdesk.yaml vulns update",
		"@BINDIR@/netdesk -c /etc/netdesk/netdesk.yaml vulns check", "ReadWritePaths=/var/lib/netdesk"} {
		if !strings.Contains(vs, want) {
			t.Errorf("netdesk-vulns.service: manca %q", want)
		}
	}
	if tm := read(t, "packaging/linux/netdesk-vulns.timer"); !strings.Contains(tm, "OnCalendar=") || !strings.Contains(tm, "Persistent=true") {
		t.Error("netdesk-vulns.timer incoerente")
	}
	bi := read(t, "build_installers.sh")
	for _, u := range []string{"netdesk-vulns.service", "netdesk-vulns.timer"} {
		if !strings.Contains(bi, "/usr/lib/systemd/system/"+u) || !strings.Contains(read(t, "packaging/linux/install.sh"), u) {
			t.Errorf("%s non installato da tutti i pacchetti", u)
		}
	}
	// Tutte le misure di icona per il tema hicolor.
	for _, s := range []string{"16x16", "22x22", "24x24", "32x32", "48x48", "64x64", "128x128", "256x256", "512x512"} {
		if _, err := os.Stat("../../packaging/icons/hicolor/" + s + "/apps/netdesk.png"); err != nil {
			t.Errorf("icona %s assente", s)
		}
	}
}

func TestICNS(t *testing.T) {
	b, err := os.ReadFile("../../packaging/macos/netdesk.icns")
	if err != nil {
		t.Fatal(err)
	}
	if string(b[:4]) != "icns" || int(binary.BigEndian.Uint32(b[4:8])) != len(b) {
		t.Fatal("intestazione icns non valida")
	}
	seen := map[string]bool{}
	for off := 8; off < len(b); {
		typ, n := string(b[off:off+4]), int(binary.BigEndian.Uint32(b[off+4:off+8]))
		if n < 8 || off+n > len(b) {
			t.Fatalf("voce %s di lunghezza non valida", typ)
		}
		if !bytes.HasPrefix(b[off+8:off+n], []byte("\x89PNG")) {
			t.Errorf("voce %s non è un PNG", typ)
		}
		seen[typ] = true
		off += n
	}
	for _, k := range []string{"ic07", "ic08", "ic09", "ic10", "ic11", "ic12", "ic13", "ic14"} {
		if !seen[k] {
			t.Errorf("icns senza %s", k)
		}
	}
}
