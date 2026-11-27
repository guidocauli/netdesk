package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netdesk/internal/collector"
)

func TestSetSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netdesk.yaml")
	os.WriteFile(path, []byte(Sample), 0o600)
	f := false
	a := collector.Source{Name: "lan", Kind: "nmap", Target: "10.0.0.0/24", Profile: "quick", Options: map[string]string{"ports": "22,80"}}
	if err := SetSource(path, "", a); err != nil {
		t.Fatal(err)
	}
	if err := SetSource(path, "", a); err == nil {
		t.Error("nome duplicato accettato")
	}
	b := collector.Source{Name: "srv", Kind: "ssh", Target: "srv1.lan", Credential: "ssh-ro", Enabled: &f}
	if err := SetSource(path, "", b); err != nil {
		t.Fatal(err)
	}
	b.Name, b.Target = "srv2", "srv2.lan"
	if err := SetSource(path, "srv", b); err != nil {
		t.Fatal(err)
	}
	if err := SetSource(path, "lan", collector.Source{Name: "srv2", Kind: "nmap", Target: "x"}); err == nil {
		t.Error("rinomina su un nome esistente accettata")
	}
	if err := SetSource(path, "", collector.Source{Name: "x", Kind: "boh", Target: "x"}); err == nil {
		t.Error("tipo sconosciuto accettato")
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range c.Sources {
		names = append(names, s.Name)
	}
	if !strings.Contains(strings.Join(names, ","), "lan") || !strings.Contains(strings.Join(names, ","), "srv2") || strings.Contains(strings.Join(names, ","), "srv,") {
		t.Fatalf("sorgenti: %v", names)
	}
	for _, s := range c.Sources {
		if s.Name == "srv2" && (s.IsEnabled() || s.Credential != "ssh-ro" || s.Target != "srv2.lan") {
			t.Errorf("srv2: %+v", s)
		}
		if s.Name == "lan" && (s.Options["ports"] != "22,80" || s.Profile != "quick") {
			t.Errorf("lan: %+v", s)
		}
	}
	if err := RemoveSource(path, "lan"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSource(path, "lan"); err == nil {
		t.Error("rimossa due volte")
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "# NetDesk - Guido Cauli") || !strings.Contains(string(data), "giorni senza avvistamenti") {
		t.Error("commenti persi")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Error("permessi")
	}
}
