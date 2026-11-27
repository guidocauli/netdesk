package creds

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func roundTrip(t *testing.T, k Key) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "credentials.age")
	v := &Vault{Entries: map[string]Entry{
		"pve-cluster": {Kind: "proxmox", Username: "netdesk@pve!ro", Secret: "token-xyz"},
	}}
	if err := Save(path, k, v); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if contains(raw, "token-xyz") {
		t.Fatal("il segreto compare in chiaro nel file")
	}
	got, err := Load(path, k)
	if err != nil {
		t.Fatal(err)
	}
	if got.Entries["pve-cluster"].Secret != "token-xyz" {
		t.Errorf("segreto non recuperato: %+v", got)
	}
}

func contains(b []byte, s string) bool { return strings.Contains(string(b), s) }

func TestPassphrase(t *testing.T) {
	roundTrip(t, Key{Passphrase: "correct horse battery staple"})
}

func TestKeyFile(t *testing.T) {
	kf := filepath.Join(t.TempDir(), "netdesk.key")
	if err := GenerateKeyFile(kf); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, Key{KeyFile: kf})
}

func TestKeyFilePermsRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	kf := filepath.Join(t.TempDir(), "netdesk.key")
	if err := GenerateKeyFile(kf); err != nil {
		t.Fatal(err)
	}
	os.Chmod(kf, 0o644)
	if err := Save(filepath.Join(t.TempDir(), "c.age"), Key{KeyFile: kf}, &Vault{}); err == nil {
		t.Error("un file di chiave 0644 deve essere rifiutato")
	}
}

func TestWrongPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.age")
	if err := Save(path, Key{Passphrase: "giusta"}, &Vault{Entries: map[string]Entry{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, Key{Passphrase: "sbagliata"}); err == nil {
		t.Error("passphrase errata accettata")
	}
}
