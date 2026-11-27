package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetDSN(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "netdesk.yaml")
	created, err := SetDSN(path, "sqlite:///srv/nd.db")
	if err != nil || !created {
		t.Fatalf("creazione: %v %v", created, err)
	}
	c, err := Load(path)
	if err != nil || c.Database.DSN != "sqlite:///srv/nd.db" || c.Credentials.File != filepath.Join(dir, "sub", "credentials.age") {
		t.Fatalf("configurazione nuova: %+v %v", c, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("permessi %o", st.Mode().Perm())
	}
	// Una configurazione esistente: cambia solo la DSN, commenti e altre chiavi restano.
	orig := "# commento in testa\napi:\n  listen: 127.0.0.1:9999 # porta\ndatabase:\n  dsn: sqlite://vecchio.db\nreconcile:\n  stale_days: 3\n"
	os.WriteFile(path, []byte(orig), 0o644)
	dsn := `postgres://nd:p%27a%22ss%40x@db.lan:5432/netdesk?sslmode=require`
	if created, err := SetDSN(path, dsn); err != nil || created {
		t.Fatal(created, err)
	}
	b, _ := os.ReadFile(path)
	s := string(b)
	for _, want := range []string{"# commento in testa", "# porta", "stale_days: 3", "127.0.0.1:9999"} {
		if !strings.Contains(s, want) {
			t.Errorf("perso %q:\n%s", want, s)
		}
	}
	c, err = Load(path)
	if err != nil || c.Database.DSN != dsn || c.Reconcile.StaleDays != 3 || c.API.Listen != "127.0.0.1:9999" {
		t.Fatalf("rilettura: %+v %v", c, err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("permessi dopo la modifica %o", st.Mode().Perm())
	}
	// Senza sezione database, e con valori ostili per YAML.
	os.WriteFile(path, []byte("api:\n  listen: 127.0.0.1:1\n"), 0o600)
	hostile := "mysql://u:a: b # c\n- d@tcp(h:3306)/db"
	if _, err := SetDSN(path, hostile); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(path); err != nil || c.Database.DSN != hostile || c.API.Listen != "127.0.0.1:1" {
		t.Fatalf("valore ostile: %q %v", c.Database.DSN, err)
	}
	os.WriteFile(path, []byte("- non una mappa\n"), 0o600)
	if _, err := SetDSN(path, "x.db"); err == nil {
		t.Error("YAML non valido accettato")
	}
}
