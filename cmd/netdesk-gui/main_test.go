package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tok")
	os.WriteFile(p, []byte("  segreto\n"), 0o600)
	if got, err := readToken(p); err != nil || got != "segreto" {
		t.Errorf("token: %q %v", got, err)
	}
	if runtime.GOOS != "windows" {
		os.Chmod(p, 0o644)
		if _, err := readToken(p); err == nil {
			t.Error("file leggibile da altri accettato")
		}
	}
	empty := filepath.Join(dir, "vuoto")
	os.WriteFile(empty, []byte("\n"), 0o600)
	if _, err := readToken(empty); err == nil {
		t.Error("file vuoto accettato")
	}
	if _, err := readToken(filepath.Join(dir, "manca")); err == nil {
		t.Error("file inesistente accettato")
	}
	t.Setenv("NETDESK_TOKEN", " da-env ")
	if got, _ := readToken(""); got != "da-env" {
		t.Errorf("variabile: %q", got)
	}
}
