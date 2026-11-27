package dbsetup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/store"
)

func TestPlanFromDSN(t *testing.T) {
	pw := `p'a"ss\ w@rd:/%?#& è`
	for _, p := range []Plan{
		{Driver: MySQL, Host: "db.lan", Port: 3307, Name: "nd", User: "u", Password: pw, TLS: "true"},
		{Driver: Postgres, Host: "db.lan", Port: 5433, Name: "nd", User: "u", Password: pw, TLS: "require"},
	} {
		got, err := PlanFromDSN(p.DSN())
		if err != nil || got.Driver != p.Driver || got.Host != p.Host || got.Port != p.Port || got.Name != p.Name ||
			got.User != p.User || got.Password != pw || got.TLS != p.TLS {
			t.Errorf("%s: %+v %v", p.DSN(), got, err)
		}
		// withPassword cambia solo la password.
		np := got
		np.Password = "nuova'#@"
		d := withPassword(p.DSN(), np)
		back, err := PlanFromDSN(d)
		if err != nil || back.Password != "nuova'#@" || back.Host != p.Host || back.TLS != p.TLS || back.Name != p.Name {
			t.Errorf("withPassword %s: %+v %v", d, back, err)
		}
	}
	if _, err := PlanFromDSN("sqlite:///tmp/x.db"); err == nil {
		t.Error("SQLite accettato")
	}
}

func TestAdminVault(t *testing.T) {
	file := filepath.Join(t.TempDir(), "credentials.age")
	key := creds.Key{Passphrase: "codice-di-sicurezza"}
	if e, err := LoadAdmin(file, key); err != nil || e != nil {
		t.Fatal(e, err)
	}
	p := Plan{Driver: MySQL, Host: "db", Port: 3306, AdminUser: "root", AdminPassword: "s3gr'eto", UserHost: "10.%", TLS: "true"}
	if err := SaveAdmin(file, key, AdminEntry(p)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	if strings.Contains(string(raw), "s3gr") || strings.Contains(string(raw), "root") {
		t.Error("archivio in chiaro")
	}
	e, err := LoadAdmin(file, key)
	if err != nil || e.Secret != "s3gr'eto" || e.Username != "root" || e.Extra["user_host"] != "10.%" || e.Kind != AdminKind {
		t.Fatal(e, err)
	}
	if _, err := LoadAdmin(file, creds.Key{Passphrase: "sbagliata"}); err == nil {
		t.Error("passphrase sbagliata accettata")
	}
	if err := (creds.Key{}).Check(); err == nil {
		t.Error("chiave vuota accettata")
	}
}

func testPasswordChange(t *testing.T, driver, env string) {
	ctx := context.Background()
	p, _ := serverPlan(t, driver, env)
	res, err := Create(ctx, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "netdesk.yaml")
	if _, err := config.SetDSN(cfgPath, res.DSN); err != nil {
		t.Fatal(err)
	}
	cfg, _ := config.Load(cfgPath)
	key := creds.Key{Passphrase: "codice"}
	if err := SaveAdmin(cfg.Credentials.File, key, AdminEntry(p)); err != nil {
		t.Fatal(err)
	}
	admin, _ := LoadAdmin(cfg.Credentials.File, key)
	canLogin := func(pw string) bool {
		q := p
		q.Password = pw
		st, err := store.Open(q.DSN())
		if err == nil {
			st.Close()
		}
		return err == nil
	}
	newPw := `n'u"o\va@#%:/ è` + driver

	// Passphrase sbagliata: nulla cambia sul server.
	c := PasswordChange{Account: AccountNetDesk, NewPassword: newPw, Admin: *admin, Key: creds.Key{Passphrase: "no"}, SaveAdmin: true}
	if err := ChangePassword(ctx, cfgPath, c, nil); err == nil || !strings.Contains(err.Error(), "decifratura") {
		t.Fatalf("passphrase sbagliata: %v", err)
	}
	if !canLogin(p.Password) || canLogin(newPw) {
		t.Fatal("password cambiata con la passphrase sbagliata")
	}

	// Registrazione fallita: si torna alla password di prima.
	failPersist = func() error { return errors.New("disco pieno") }
	c.Key = key
	err = ChangePassword(ctx, cfgPath, c, nil)
	failPersist = nil
	if err == nil || !strings.Contains(err.Error(), "disco pieno") {
		t.Fatalf("errore simulato: %v", err)
	}
	if !canLogin(p.Password) || canLogin(newPw) {
		t.Fatal("password di prima non rimessa")
	}

	// Cambio riuscito: server, DSN e registro delle azioni.
	var steps []string
	if err := ChangePassword(ctx, cfgPath, c, func(f string, a ...any) { steps = append(steps, f) }); err != nil {
		t.Fatal(err)
	}
	if !canLogin(newPw) || canLogin(p.Password) || len(steps) < 3 {
		t.Fatalf("cambio: %v", steps)
	}
	cfg, _ = config.Load(cfgPath)
	if got, _ := PlanFromDSN(cfg.Database.DSN); got.Password != newPw || got.TLS != p.TLS {
		t.Fatalf("DSN non aggiornata: %+v", got)
	}
	st, err := store.Open(cfg.Database.DSN)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var req string
	st.DB.QueryRow(`SELECT COUNT(*) FROM action_log WHERE action = 'db.password'`).Scan(&n)
	st.DB.QueryRow(`SELECT CAST(request AS CHAR(200)) FROM action_log WHERE action = 'db.password'`).Scan(&req)
	if driver == Postgres {
		st.DB.QueryRow(`SELECT request::text FROM action_log WHERE action = 'db.password'`).Scan(&req)
	}
	st.Close()
	if n != 1 || strings.Contains(req, "nuo") {
		t.Errorf("registro: %d %q", n, req)
	}
	// Uguale a quella attuale: rifiutata.
	if err := ChangePassword(ctx, cfgPath, c, nil); err == nil {
		t.Error("password uguale accettata")
	}

	// Amministratore: si cambia e si salva, poi si rimette com'era.
	adminNew := `adm'#"\x` + driver
	ca := PasswordChange{Account: AccountAdmin, NewPassword: adminNew, Admin: *admin, Key: key, SaveAdmin: true}
	t.Cleanup(func() {
		q := p
		q.AdminPassword = adminNew
		alterPassword(context.Background(), q, AccountAdmin, p.AdminPassword)
	})
	if err := ChangePassword(ctx, cfgPath, ca, nil); err != nil {
		t.Fatal(err)
	}
	saved, _ := LoadAdmin(cfg.Credentials.File, key)
	if saved.Secret != adminNew || pingAdmin(ctx, Plan{Driver: driver, Host: p.Host, Port: p.Port, TLS: p.TLS,
		AdminUser: p.AdminUser, AdminPassword: adminNew}) != nil {
		t.Fatal("amministratore non aggiornato")
	}
	ca.Admin, ca.NewPassword = *saved, p.AdminPassword
	if err := ChangePassword(ctx, cfgPath, ca, nil); err != nil {
		t.Fatal(err)
	}
	if saved, _ = LoadAdmin(cfg.Credentials.File, key); saved.Secret != p.AdminPassword {
		t.Fatal("amministratore non rimesso")
	}
	// Senza SaveAdmin non si cambia l'amministratore (la password salvata diventerebbe vecchia).
	ca.SaveAdmin = false
	ca.NewPassword = "altra"
	if err := ChangePassword(ctx, cfgPath, ca, nil); err == nil {
		t.Error("amministratore cambiato senza aggiornare l'archivio")
	}
	// Credenziali salvate per un altro server: rifiutate.
	other := *saved
	other.Extra = map[string]string{"driver": driver, "host": "altro.lan"}
	c.Admin, c.NewPassword = other, "x1"
	if err := ChangePassword(ctx, cfgPath, c, nil); err == nil || !strings.Contains(err.Error(), "altro.lan") {
		t.Errorf("server diverso: %v", err)
	}
}

func TestMySQLPassword(t *testing.T)    { testPasswordChange(t, MySQL, "NETDESK_TEST_ADMIN_MYSQL") }
func TestPostgresPassword(t *testing.T) { testPasswordChange(t, Postgres, "NETDESK_TEST_ADMIN_PG") }
