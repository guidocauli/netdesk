package collector

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"netdesk/internal/creds"
)

// Test contro un sshd reale: NETDESK_TEST_SSH=127.0.0.1:2222 con l'utente
// ndscan (password in NETDESK_TEST_SSH_PASSWORD) e, se NETDESK_TEST_SSH_KEY
// è impostato, la chiave cifrata con passphrase "frase segreta".
func TestSSHIntegration(t *testing.T) {
	target := os.Getenv("NETDESK_TEST_SSH")
	if target == "" {
		t.Skip("NETDESK_TEST_SSH non impostato")
	}
	pw := os.Getenv("NETDESK_TEST_SSH_PASSWORD")
	known := filepath.Join(t.TempDir(), "known_hosts")
	src := Source{Name: "lab", Kind: "ssh", Target: target, Options: map[string]string{"known_hosts": known}}
	cred := &creds.Entry{Kind: "ssh", Username: "ndscan", Secret: pw}

	// Host sconosciuto in modalità strict: rifiutato.
	if _, err := (SSH{}).Collect(context.Background(), src, cred); err == nil || !strings.Contains(err.Error(), "non esiste") {
		t.Fatalf("known_hosts assente: %v", err)
	}
	os.WriteFile(known, nil, 0o600)
	if _, err := (SSH{}).Collect(context.Background(), src, cred); err == nil || !strings.Contains(err.Error(), "sconosciuto") {
		t.Fatalf("host sconosciuto accettato: %v", err)
	}
	// accept-new registra la chiave; dopo funziona anche in strict.
	src.Options["host_key"] = "accept-new"
	if _, err := (SSH{}).Collect(context.Background(), src, cred); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(known)
	if !strings.Contains(string(b), "[127.0.0.1]:2222") {
		t.Errorf("known_hosts: %q", b)
	}
	delete(src.Options, "host_key")
	res, err := SSH{}.Collect(context.Background(), src, cred)
	if err != nil {
		t.Fatal(err)
	}
	a := res.Assets[0]
	want, _ := exec.Command("dpkg-query", "-W", "-f", "${db:Status-Abbrev}\n").Output()
	installed := 0
	for _, l := range strings.Split(string(want), "\n") {
		if len(l) > 1 && l[1] == 'i' {
			installed++
		}
	}
	if !a.PackagesKnown || len(a.Packages) == 0 || len(a.Packages) > installed || a.Ecosystem != "Ubuntu:24.04:LTS" {
		t.Errorf("pacchetti %d (installati %d), ecosistema %q", len(a.Packages), installed, a.Ecosystem)
	}
	if a.Ref != "ssh:lab/127.0.0.1" || a.Name == "" || len(a.Interfaces) == 0 {
		t.Errorf("asset %+v", a)
	}
	t.Logf("%s %s %s: %d pacchetti, %d interfacce, avvisi %v", a.Name, a.Kind, a.OSName, len(a.Packages), len(a.Interfaces), res.Warnings)

	// Chiave cambiata: sempre rifiutata, anche con accept-new.
	os.WriteFile(known, []byte("[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"), 0o600)
	src.Options["host_key"] = "accept-new"
	if _, err := (SSH{}).Collect(context.Background(), src, cred); err == nil || !strings.Contains(err.Error(), "cambiata") {
		t.Fatalf("chiave cambiata accettata: %v", err)
	}
	os.WriteFile(known, b, 0o600)

	// Password errata.
	if _, err := (SSH{}).Collect(context.Background(), src, &creds.Entry{Username: "ndscan", Secret: "sbagliata"}); err == nil {
		t.Error("password errata accettata")
	}
	// Chiave cifrata: senza passphrase errore chiaro, con passphrase funziona.
	if kf := os.Getenv("NETDESK_TEST_SSH_KEY"); kf != "" {
		// Una copia con permessi aperti viene rifiutata.
		open := filepath.Join(t.TempDir(), "id_aperta")
		data, _ := os.ReadFile(kf)
		os.WriteFile(open, data, 0o644)
		if _, err := (SSH{}).Collect(context.Background(), src, &creds.Entry{Username: "ndscan", Secret: "frase segreta", Extra: map[string]string{"key_file": open}}); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("chiave con permessi aperti: %v", err)
		}
		os.Chmod(kf, 0o600)
		if _, err := (SSH{}).Collect(context.Background(), src, &creds.Entry{Username: "ndscan", Extra: map[string]string{"key_file": kf}}); err == nil || !strings.Contains(err.Error(), "passphrase") {
			t.Errorf("chiave senza passphrase: %v", err)
		}
		if _, err := (SSH{}).Collect(context.Background(), src, &creds.Entry{Username: "ndscan", Secret: "frase segreta", Extra: map[string]string{"key_file": kf}}); err != nil {
			t.Errorf("chiave: %v", err)
		}
	}
	// Un host irraggiungibile diventa un avviso se gli altri rispondono.
	src.Target = target + ", 127.0.0.1:1"
	res, err = SSH{}.Collect(context.Background(), src, cred)
	if err != nil || len(res.Assets) != 1 || len(res.Warnings) == 0 {
		t.Errorf("host irraggiungibile: %v %d %v", err, len(res.Assets), res.Warnings)
	}
}
