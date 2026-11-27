// Package dbsetup crea un database vuoto per NetDesk: il file SQLite, oppure
// database e utente su MySQL/MariaDB o PostgreSQL (con le credenziali di un
// amministratore), poi applica lo schema. È la base del wizard della GUI e di
// "netdesk db create".
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package dbsetup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"netdesk/internal/store"
)

// Driver supportati.
const (
	SQLite   = "sqlite"
	MySQL    = "mysql"
	Postgres = "postgres"
)

// Plan descrive il database da creare.
type Plan struct {
	Driver string

	// SQLite: percorso del file.
	Path string

	// MySQL/MariaDB e PostgreSQL.
	Host     string
	Port     int
	Name     string // database
	User     string // utente con cui NetDesk lavora
	Password string
	// TLS: per PostgreSQL è lo sslmode (disable, prefer, require, verify-ca,
	// verify-full); per MySQL il parametro tls (false, preferred, true,
	// skip-verify). Vuoto = prefer / preferred.
	TLS string

	// CreateOnServer: crea database e utente con le credenziali
	// dell'amministratore; altrimenti devono già esistere.
	CreateOnServer bool
	AdminUser      string
	AdminPassword  string
	// UserHost: per MySQL, da dove l'utente può collegarsi ('%' = ovunque).
	UserHost string
}

var (
	identRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)
	userHostRe = regexp.MustCompile(`^[A-Za-z0-9.%_:-]{1,255}$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
)

// DefaultPort restituisce la porta predefinita del driver.
func DefaultPort(driver string) int {
	switch driver {
	case MySQL:
		return 3306
	case Postgres:
		return 5432
	}
	return 0
}

// Validate controlla i parametri prima di toccare qualsiasi cosa.
func (p *Plan) Validate() error {
	switch p.Driver {
	case SQLite:
		if strings.TrimSpace(p.Path) == "" {
			return errors.New("manca il percorso del file SQLite")
		}
		if strings.ContainsAny(p.Path, "?\x00") {
			return errors.New("il percorso del file SQLite non può contenere ? o NUL")
		}
		return nil
	case MySQL, Postgres:
	default:
		return fmt.Errorf("database %q non supportato (sqlite, mysql, postgres)", p.Driver)
	}
	if p.Host == "" {
		p.Host = "localhost"
	}
	if !hostRe.MatchString(p.Host) {
		return fmt.Errorf("host non valido %q", p.Host)
	}
	if p.Port == 0 {
		p.Port = DefaultPort(p.Driver)
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("porta non valida %d", p.Port)
	}
	if !identRe.MatchString(p.Name) {
		return fmt.Errorf("nome del database non valido %q: lettere, cifre e _, al massimo 63 caratteri, non inizia con una cifra", p.Name)
	}
	if !identRe.MatchString(p.User) || (p.Driver == MySQL && len(p.User) > 32) {
		return fmt.Errorf("nome utente non valido %q: lettere, cifre e _ (MySQL: al massimo 32 caratteri)", p.User)
	}
	if strings.ContainsRune(p.Password, 0) || strings.ContainsRune(p.AdminPassword, 0) {
		return errors.New("le password non possono contenere il carattere NUL")
	}
	if p.Password == "" {
		return errors.New("serve una password per l'utente di NetDesk")
	}
	switch p.Driver {
	case Postgres:
		switch p.TLS {
		case "", "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
		default:
			return fmt.Errorf("sslmode non valido %q", p.TLS)
		}
	case MySQL:
		switch p.TLS {
		case "", "false", "preferred", "true", "skip-verify":
		default:
			return fmt.Errorf("tls non valido %q (false, preferred, true, skip-verify)", p.TLS)
		}
		if p.UserHost == "" {
			p.UserHost = "%"
		}
		if !userHostRe.MatchString(p.UserHost) {
			return fmt.Errorf("host dell'utente non valido %q", p.UserHost)
		}
	}
	if p.CreateOnServer {
		if p.AdminUser == "" {
			return errors.New("per creare database e utente serve l'amministratore del server")
		}
		if p.AdminUser == p.User {
			return errors.New("l'utente di NetDesk deve essere diverso dall'amministratore")
		}
	}
	return nil
}

// DSN è la stringa di connessione per la configurazione (database.dsn).
func (p Plan) DSN() string {
	switch p.Driver {
	case SQLite:
		abs, err := filepath.Abs(p.Path)
		if err != nil {
			abs = p.Path
		}
		return "sqlite://" + abs
	case MySQL:
		return "mysql://" + p.mysqlConfig(p.User, p.Password, p.Name).FormatDSN()
	case Postgres:
		return p.pgURL(p.User, p.Password, p.Name)
	}
	return ""
}

func (p Plan) mysqlConfig(user, pass, db string) *mysql.Config {
	c := mysql.NewConfig()
	c.User, c.Passwd, c.Net, c.Addr, c.DBName = user, pass, "tcp", net.JoinHostPort(p.Host, strconv.Itoa(p.Port)), db
	tls := p.TLS
	if tls == "" {
		tls = "preferred"
	}
	c.TLSConfig = tls
	c.Timeout = 10 * time.Second
	return c
}

func (p Plan) pgURL(user, pass, db string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: net.JoinHostPort(p.Host, strconv.Itoa(p.Port)), Path: "/" + db}
	mode := p.TLS
	if mode == "" {
		mode = "prefer"
	}
	u.RawQuery = url.Values{"sslmode": {mode}, "connect_timeout": {"10"}}.Encode()
	return u.String()
}

// Result descrive cosa è stato fatto.
type Result struct {
	DSN           string   `json:"-"`
	Driver        string   `json:"driver"`
	Existing      bool     `json:"existing"` // il database era già di NetDesk
	SchemaVersion int64    `json:"schema_version"`
	Steps         []string `json:"steps"`
}

// Create crea il database (se serve) e applica lo schema. Non tocca mai un
// database che contiene già tabelle non di NetDesk.
func Create(ctx context.Context, p Plan, progress func(string)) (*Result, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	res := &Result{Driver: p.Driver}
	step := func(f string, a ...any) {
		s := fmt.Sprintf(f, a...)
		res.Steps = append(res.Steps, s)
		if progress != nil {
			progress(s)
		}
	}
	switch p.Driver {
	case SQLite:
		if err := prepareSQLite(p.Path, step); err != nil {
			return nil, err
		}
	case MySQL:
		if p.CreateOnServer {
			if err := createMySQL(ctx, p, step); err != nil {
				return nil, err
			}
		}
	case Postgres:
		if p.CreateOnServer {
			if err := createPostgres(ctx, p, step); err != nil {
				return nil, err
			}
		}
	}
	res.DSN = p.DSN()
	st, err := store.Open(res.DSN)
	if err != nil {
		return nil, fmt.Errorf("connessione con l'utente %s: %w", p.User, err)
	}
	defer st.Close()
	step("connessione riuscita (%s)", st.D.Name())
	n, netdesk, err := tableCount(ctx, st)
	if err != nil {
		return nil, err
	}
	switch {
	case n > 0 && !netdesk:
		return nil, fmt.Errorf("il database contiene già %d tabelle che non sono di NetDesk: scegliere un database vuoto", n)
	case netdesk:
		res.Existing = true
		step("il database è già di NetDesk: si aggiorna lo schema se serve")
	}
	if err := st.Migrate(); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	if res.SchemaVersion, err = st.SchemaVersion(); err != nil {
		return nil, err
	}
	step("schema alla versione %d", res.SchemaVersion)
	if p.Driver == SQLite {
		for _, f := range []string{p.Path, p.Path + "-wal", p.Path + "-shm"} {
			os.Chmod(f, 0o600)
		}
	}
	return res, nil
}

// prepareSQLite crea la cartella (0700) e il file vuoto (0600).
func prepareSQLite(path string, step func(string, ...any)) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st, err := os.Stat(path)
	switch {
	case err == nil && st.IsDir():
		return fmt.Errorf("%s è una cartella", path)
	case err == nil:
		step("il file %s esiste già", path)
		return nil
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	step("file %s creato", path)
	return f.Close()
}

// tableCount conta le tabelle del database e dice se c'è lo schema di NetDesk.
func tableCount(ctx context.Context, st *store.Store) (int, bool, error) {
	var q string
	switch st.D.Name() {
	case SQLite:
		q = `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`
	case MySQL:
		q = `SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE()`
	default:
		// pg_class, non information_schema: questa mostra solo le tabelle su cui
		// l'utente ha permessi, e un database d'altri sembrerebbe vuoto.
		q = `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p', 'v', 'm', 'f')`
	}
	rows, err := st.DB.QueryContext(ctx, q)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	n, netdesk := 0, false
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return 0, false, err
		}
		n++
		if name == "goose_db_version" {
			netdesk = true
		}
	}
	return n, netdesk, rows.Err()
}

// ---------- MySQL / MariaDB ----------

func createMySQL(ctx context.Context, p Plan, step func(string, ...any)) error {
	db, err := sql.Open("mysql", p.mysqlConfig(p.AdminUser, p.AdminPassword, "").FormatDSN())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connessione come amministratore %s: %w", p.AdminUser, err)
	}
	step("connesso come %s", p.AdminUser)
	var mode string
	if err := db.QueryRowContext(ctx, `SELECT @@SESSION.sql_mode`).Scan(&mode); err != nil {
		return err
	}
	lit := func(s string) string { return mysqlString(s, strings.Contains(mode, "NO_BACKSLASH_ESCAPES")) }
	db1 := "`" + p.Name + "`"
	acct := lit(p.User) + "@" + lit(p.UserHost)

	var exists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name = ?`, p.Name).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		// Prima di qualsiasi modifica: un database d'altri non si tocca.
		var n, nd int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(table_name = 'goose_db_version'), 0) FROM information_schema.tables WHERE table_schema = ?`,
			p.Name).Scan(&n, &nd); err != nil {
			return err
		}
		if n > 0 && nd == 0 {
			return fmt.Errorf("il database %s contiene già %d tabelle che non sono di NetDesk: scegliere un database vuoto", p.Name, n)
		}
	}
	if exists == 0 {
		if _, err := db.ExecContext(ctx, `CREATE DATABASE `+db1+` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`); err != nil {
			return fmt.Errorf("creazione del database %s: %w", p.Name, err)
		}
		step("database %s creato (utf8mb4)", p.Name)
	} else {
		step("il database %s esiste già", p.Name)
	}
	users := -1 // sconosciuto: l'amministratore non può leggere mysql.user
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mysql.user WHERE user = ? AND host = ?`, p.User, p.UserHost).Scan(&users)
	if users == -1 {
		if _, err := db.ExecContext(ctx, `CREATE USER IF NOT EXISTS `+acct+` IDENTIFIED BY `+lit(p.Password)); err != nil {
			return fmt.Errorf("creazione dell'utente %s: %w", p.User, err)
		}
		step("utente %s@%s creato (se esisteva già, password invariata)", p.User, p.UserHost)
	} else if users == 0 {
		if _, err := db.ExecContext(ctx, `CREATE USER `+acct+` IDENTIFIED BY `+lit(p.Password)); err != nil {
			return fmt.Errorf("creazione dell'utente %s: %w", p.User, err)
		}
		step("utente %s@%s creato", p.User, p.UserHost)
	} else {
		step("l'utente %s@%s esiste già: password invariata", p.User, p.UserHost)
	}
	if _, err := db.ExecContext(ctx, `GRANT ALL PRIVILEGES ON `+db1+`.* TO `+acct); err != nil {
		return fmt.Errorf("permessi a %s: %w", p.User, err)
	}
	step("permessi su %s concessi a %s", p.Name, p.User)
	return nil
}

// mysqlString è una stringa letterale MySQL: apici raddoppiati e, salvo
// NO_BACKSLASH_ESCAPES, backslash raddoppiati. Serve solo dove MySQL non
// accetta parametri (nomi utente e password in CREATE USER).
func mysqlString(s string, noBackslash bool) string {
	if !noBackslash {
		s = strings.ReplaceAll(s, `\`, `\\`)
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// ---------- PostgreSQL ----------

func createPostgres(ctx context.Context, p Plan, step func(string, ...any)) error {
	db, err := sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, "postgres"))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connessione come amministratore %s: %w", p.AdminUser, err)
	}
	step("connesso come %s", p.AdminUser)
	// Prima di qualsiasi modifica: un database esistente con tabelle d'altri non si tocca.
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_database WHERE datname = $1`, p.Name).Scan(&exists); err != nil {
		return err
	}
	if exists > 0 {
		tdb, err := sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, p.Name))
		if err != nil {
			return err
		}
		var n, nd int
		err = tdb.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE c.relname = 'goose_db_version') FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')`).Scan(&n, &nd)
		tdb.Close()
		if err != nil {
			return fmt.Errorf("lettura del database %s: %w", p.Name, err)
		}
		if n > 0 && nd == 0 {
			return fmt.Errorf("il database %s contiene già %d tabelle che non sono di NetDesk: scegliere un database vuoto", p.Name, n)
		}
	}
	var scs string
	if err := db.QueryRowContext(ctx, `SHOW standard_conforming_strings`).Scan(&scs); err != nil {
		return err
	}
	role := `"` + p.User + `"`
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_roles WHERE rolname = $1`, p.User).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := db.ExecContext(ctx, `CREATE ROLE `+role+` LOGIN PASSWORD `+pgString(p.Password, scs == "on")); err != nil {
			return fmt.Errorf("creazione dell'utente %s: %w", p.User, err)
		}
		step("utente %s creato", p.User)
	} else {
		step("l'utente %s esiste già: password invariata", p.User)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_database WHERE datname = $1`, p.Name).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		// CREATE DATABASE con OWNER richiede che l'amministratore possa
		// assumere il ruolo: un superutente può, altrimenti si concede.
		var super bool
		db.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super)
		if !super {
			if _, err := db.ExecContext(ctx, `GRANT `+role+` TO CURRENT_USER`); err != nil {
				return fmt.Errorf("l'amministratore non può assegnare il database a %s: %w", p.User, err)
			}
		}
		if _, err := db.ExecContext(ctx, `CREATE DATABASE "`+p.Name+`" OWNER `+role+` ENCODING 'UTF8' TEMPLATE template0`); err != nil {
			return fmt.Errorf("creazione del database %s: %w", p.Name, err)
		}
		step("database %s creato (proprietario %s, UTF8)", p.Name, p.User)
	} else {
		var owner string
		db.QueryRowContext(ctx, `SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = $1`, p.Name).Scan(&owner)
		step("il database %s esiste già (proprietario %s)", p.Name, owner)
		if owner != p.User {
			if _, err := db.ExecContext(ctx, `GRANT CREATE, CONNECT, TEMPORARY ON DATABASE "`+p.Name+`" TO `+role); err != nil {
				return fmt.Errorf("permessi a %s: %w", p.User, err)
			}
			// Da PostgreSQL 15 lo schema public non è più scrivibile da tutti.
			sdb, err := sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, p.Name))
			if err != nil {
				return err
			}
			defer sdb.Close()
			if _, err := sdb.ExecContext(ctx, `GRANT USAGE, CREATE ON SCHEMA public TO `+role); err != nil {
				return fmt.Errorf("permessi sullo schema public a %s: %w", p.User, err)
			}
			step("permessi su %s concessi a %s", p.Name, p.User)
		}
	}
	return nil
}

// pgString è una stringa letterale PostgreSQL per la password di CREATE ROLE,
// dove i parametri non sono ammessi.
func pgString(s string, standard bool) string {
	if !standard {
		return "E'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// DropForTests elimina database e utente creati da un piano (solo per i test).
func DropForTests(p Plan) {
	if p.Driver != Postgres {
		return
	}
	db, err := sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, "postgres"))
	if err != nil {
		return
	}
	defer db.Close()
	db.Exec(`DROP DATABASE IF EXISTS "` + p.Name + `" WITH (FORCE)`)
	db.Exec(`DROP ROLE IF EXISTS "` + p.User + `"`)
}
