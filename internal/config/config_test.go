package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWebEnabled(t *testing.T) {
	dir := t.TempDir()
	for body, want := range map[string]bool{
		"api:\n  listen: 127.0.0.1:8470\n":               true,
		"api:\n  listen: 127.0.0.1:8470\n  web: true\n":  true,
		"api:\n  listen: 127.0.0.1:8470\n  web: false\n": false,
	} {
		p := filepath.Join(dir, "c.yaml")
		os.WriteFile(p, []byte(body), 0o600)
		c, err := Load(p)
		if err != nil {
			t.Fatal(err)
		}
		if c.WebEnabled() != want {
			t.Errorf("%q: WebEnabled=%v, atteso %v", body, c.WebEnabled(), want)
		}
	}
	if !Default().WebEnabled() {
		t.Error("predefinito: web deve essere attivo")
	}
}

func TestSampleLoads(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.yaml")
	os.WriteFile(p, []byte(Sample), 0o600)
	if _, err := Load(p); err != nil {
		t.Fatalf("la configurazione di esempio non si carica: %v", err)
	}
}
