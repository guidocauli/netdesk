package dbsetup

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netdesk/internal/store"
)

func TestSQLite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "nuova", "netdesk.db")
	var steps []string
	res, err := Create(ctx, Plan{Driver: SQLite, Path: path}, func(s string) { steps = append(steps, s) })
	if err != nil || res.Existing || res.SchemaVersion < 4 || len(steps) < 3 {
		t.Fatalf("%+v %v %v", res, err, steps)
	}
	for _, f := range []string{path, filepath.Dir(path)} {
		st, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o600)
		if st.IsDir() {
			want = 0o700
		}
		if st.Mode().Perm() != want {
			t.Errorf("%s: permessi %o", f, st.Mode().Perm())
		}
	}
	if !strings.HasPrefix(res.DSN, "sqlite:///") {
		t.Errorf("DSN %q", res.DSN)
	}
	// Di nuovo: è già di NetDesk.
	if res, err = Create(ctx, Plan{Driver: SQLite, Path: path}, nil); err != nil || !res.Existing {
		t.Fatalf("esistente: %+v %v", res, err)
	}
	// Un database SQLite di un altro programma non si tocca.
	other := filepath.Join(dir, "altro.db")
	db, _ := sql.Open("sqlite", other)
	db.Exec(`CREATE TABLE clienti (id INTEGER)`)
	db.Close()
	if _, err := Create(ctx, Plan{Driver: SQLite, Path: other}, nil); err == nil || !strings.Contains(err.Error(), "non sono di NetDesk") {
		t.Errorf("database estraneo: %v", err)
	}
	db, _ = sql.Open("sqlite", other)
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'goose_db_version'`).Scan(&n)
	db.Close()
	if n != 0 {
		t.Error("schema applicato a un database estraneo")
	}
	if _, err := Create(ctx, Plan{Driver: SQLite, Path: dir}, nil); err == nil {
		t.Error("cartella accettata come file")
	}
}

func TestValidate(t *testing.T) {
	ok := Plan{Driver: Postgres, Host: "db.lan", Name: "netdesk", User: "netdesk", Password: "x"}
	if err := ok.Validate(); err != nil || ok.Port != 5432 {
		t.Fatalf("%v %d", err, ok.Port)
	}
	for _, p := range []Plan{
		{Driver: "oracle"},
		{Driver: SQLite},
		{Driver: SQLite, Path: "a.db?mode=memory"},
		{Driver: Postgres, Host: "db", Name: "net-desk", User: "u", Password: "x"},
		{Driver: Postgres, Host: "db", Name: `x"; DROP DATABASE y; --`, User: "u", Password: "x"},
		{Driver: Postgres, Host: "db", Name: "1db", User: "u", Password: "x"},
		{Driver: MySQL, Host: "db", Name: "nd", User: "u` OR 1", Password: "x"},
		{Driver: MySQL, Host: "db", Name: "nd", User: strings.Repeat("u", 33), Password: "x"},
		{Driver: MySQL, Host: "db", Name: "nd", User: "u", Password: "x", UserHost: "a'b"},
		{Driver: MySQL, Host: "db host", Name: "nd", User: "u", Password: "x"},
		{Driver: MySQL, Host: "db", Port: 70000, Name: "nd", User: "u", Password: "x"},
		{Driver: MySQL, Host: "db", Name: "nd", User: "u", Password: ""},
		{Driver: MySQL, Host: "db", Name: "nd", User: "u", Password: "a\x00b"},
		{Driver: MySQL, Host: "db", Name: "nd", User: "u", Password: "x", TLS: "maybe"},
		{Driver: Postgres, Host: "db", Name: "nd", User: "u", Password: "x", CreateOnServer: true},
		{Driver: Postgres, Host: "db", Name: "nd", User: "u", Password: "x", CreateOnServer: true, AdminUser: "u"},
	} {
		if err := p.Validate(); err == nil {
			t.Errorf("accettato: %+v", p)
		}
	}
}

func TestDSN(t *testing.T) {
	pw := `p'a"ss\ w@rd:/%?#&`
	for _, p := range []Plan{
		{Driver: MySQL, Host: "db.lan", Port: 3307, Name: "nd", User: "netdesk", Password: pw, TLS: "true"},
		{Driver: Postgres, Host: "db.lan", Port: 5433, Name: "nd", User: "netdesk", Password: pw, TLS: "verify-full"},
	} {
		d, driverDSN, err := store.ParseDSN(p.DSN())
		if err != nil || d.Name() != p.Driver {
			t.Fatalf("%s: %v", p.DSN(), err)
		}
		if strings.Contains(driverDSN, "db.lan") == false {
			t.Errorf("host perso: %s", driverDSN)
		}
	}
}

func TestStringLiterals(t *testing.T) {
	for in, want := range map[string]string{`a'b`: `'a''b'`, `a\'b`: `'a\\''b'`} {
		if got := mysqlString(in, false); got != want {
			t.Errorf("mysql %q = %q", in, got)
		}
	}
	if got := mysqlString(`a\'b`, true); got != `'a\''b'` {
		t.Errorf("NO_BACKSLASH_ESCAPES: %q", got)
	}
	if got := pgString(`a\'b`, true); got != `'a\''b'` {
		t.Errorf("pg standard: %q", got)
	}
	if got := pgString(`a\'b`, false); got != `E'a\\''b'` {
		t.Errorf("pg escape: %q", got)
	}
}

// Test con server veri: NETDESK_TEST_ADMIN_PG e NETDESK_TEST_ADMIN_MYSQL nel
// formato host:porta:utente:password di un amministratore.
func serverPlan(t *testing.T, driver, env string) (Plan, func(Plan)) {
	v := os.Getenv(env)
	if v == "" {
		t.Skip(env + " non impostato")
	}
	f := strings.SplitN(v, ":", 4)
	if len(f) != 4 {
		t.Fatalf("%s: host:porta:utente:password", env)
	}
	port := 0
	for _, c := range f[1] {
		port = port*10 + int(c-'0')
	}
	p := Plan{Driver: driver, Host: f[0], Port: port, Name: "nd_wizard_test", User: "nd_wizard_user",
		Password: `p'a"ss\ w@rd:/%?#& ` + "è", TLS: map[string]string{MySQL: "false", Postgres: "disable"}[driver],
		CreateOnServer: true, AdminUser: f[2], AdminPassword: f[3]}
	drop := func(p Plan) {
		switch driver {
		case MySQL:
			db, _ := sql.Open("mysql", p.mysqlConfig(p.AdminUser, p.AdminPassword, "").FormatDSN())
			db.Exec("DROP DATABASE IF EXISTS `" + p.Name + "`")
			db.Exec("DROP DATABASE IF EXISTS `nd_wizard_foreign`")
			db.Exec("DROP USER IF EXISTS '" + p.User + "'@'%'")
			db.Close()
		case Postgres:
			db, _ := sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, "postgres"))
			db.Exec(`DROP DATABASE IF EXISTS "` + p.Name + `" WITH (FORCE)`)
			db.Exec(`DROP DATABASE IF EXISTS nd_wizard_foreign WITH (FORCE)`)
			db.Exec(`DROP ROLE IF EXISTS "` + p.User + `"`)
			db.Close()
		}
	}
	drop(p)
	t.Cleanup(func() { drop(p) })
	return p, drop
}

func testServer(t *testing.T, driver, env string) {
	ctx := context.Background()
	p, _ := serverPlan(t, driver, env)
	res, err := Create(ctx, p, func(s string) { t.Log(s) })
	if err != nil || res.Existing || res.SchemaVersion < 4 {
		t.Fatalf("creazione: %+v %v", res, err)
	}
	// La DSN funziona da sola, con la password piena di caratteri speciali.
	st, err := store.Open(res.DSN)
	if err != nil {
		t.Fatalf("riapertura: %v", err)
	}
	if v, _ := st.SchemaVersion(); v != res.SchemaVersion {
		t.Errorf("versione %d", v)
	}
	st.Close()
	// Seconda volta: database e utente esistono, lo schema è già di NetDesk.
	if res, err = Create(ctx, p, nil); err != nil || !res.Existing {
		t.Fatalf("seconda creazione: %+v %v", res, err)
	}
	// Senza creazione sul server, con la password sbagliata: errore chiaro.
	bad := p
	bad.CreateOnServer, bad.Password = false, "sbagliata"
	if _, err := Create(ctx, bad, nil); err == nil || !strings.Contains(err.Error(), p.User) {
		t.Errorf("password errata: %v", err)
	}
	// Amministratore con password errata.
	bad = p
	bad.AdminPassword = "sbagliata"
	if _, err := Create(ctx, bad, nil); err == nil || !strings.Contains(err.Error(), "amministratore") {
		t.Errorf("amministratore errato: %v", err)
	}
	// Un database esistente con tabelle d'altri non si tocca.
	foreign := p
	foreign.Name = "nd_wizard_foreign"
	switch driver {
	case MySQL:
		db, _ := sql.Open("mysql", p.mysqlConfig(p.AdminUser, p.AdminPassword, "").FormatDSN())
		db.Exec("CREATE DATABASE nd_wizard_foreign")
		db.Exec("CREATE TABLE nd_wizard_foreign.clienti (id INT)")
		db.Close()
	case Postgres:
		db, _ := sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, "postgres"))
		db.Exec("CREATE DATABASE nd_wizard_foreign")
		db.Close()
		db, _ = sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, "nd_wizard_foreign"))
		db.Exec("CREATE TABLE clienti (id INT)")
		db.Close()
	}
	if _, err := Create(ctx, foreign, nil); err == nil || !strings.Contains(err.Error(), "non sono di NetDesk") {
		t.Errorf("database estraneo: %v", err)
	}
	// Senza creazione sul server (l'utente esiste già): rifiutato lo stesso.
	foreign.CreateOnServer = false
	if _, err := Create(ctx, foreign, nil); err == nil {
		t.Error("database estraneo accettato senza amministratore")
	}
	// Il rifiuto arriva prima di qualsiasi modifica: nessun permesso concesso.
	switch driver {
	case MySQL:
		db, _ := sql.Open("mysql", p.mysqlConfig(p.AdminUser, p.AdminPassword, "").FormatDSN())
		var n int
		db.QueryRow(`SELECT COUNT(*) FROM mysql.db WHERE db = 'nd_wizard_foreign' AND user = ?`, p.User).Scan(&n)
		db.Close()
		if n != 0 {
			t.Error("permessi concessi sul database estraneo")
		}
	case Postgres:
		db, _ := sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, "postgres"))
		var ok bool
		db.QueryRow(`SELECT has_database_privilege($1, 'nd_wizard_foreign', 'CREATE')`, p.User).Scan(&ok)
		db.Close()
		if ok {
			t.Error("permessi concessi sul database estraneo")
		}
	}
}

func TestMySQLServer(t *testing.T)    { testServer(t, MySQL, "NETDESK_TEST_ADMIN_MYSQL") }
func TestPostgresServer(t *testing.T) { testServer(t, Postgres, "NETDESK_TEST_ADMIN_PG") }

// Un amministratore PostgreSQL senza superutente (CREATEDB, CREATEROLE), come
// nei servizi gestiti.
func TestPostgresLimitedAdmin(t *testing.T) {
	if os.Getenv("NETDESK_TEST_ADMIN_PG_LIMITED") == "" {
		t.Skip("NETDESK_TEST_ADMIN_PG_LIMITED non impostato")
	}
	p, _ := serverPlan(t, Postgres, "NETDESK_TEST_ADMIN_PG_LIMITED")
	res, err := Create(context.Background(), p, func(s string) { t.Log(s) })
	if err != nil || res.SchemaVersion < 4 {
		t.Fatalf("%+v %v", res, err)
	}
}
