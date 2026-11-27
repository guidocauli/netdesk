// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"netdesk/internal/ipaddr"
)

// Dialect racchiude le differenze tra SQLite, MySQL/MariaDB e PostgreSQL.
// Tutto il resto del codice usa lo stesso modello logico.
type Dialect interface {
	Name() string         // sqlite, mysql, postgres
	Driver() string       // nome del driver database/sql
	GooseDialect() string // dialetto per goose
	MigrationsDir() string
	// Ph restituisce il segnaposto per l'n-esimo argomento (1-based).
	Ph(n int) string
	// AddrArg converte un indirizzo nel valore da passare alla query.
	AddrArg(a ipaddr.Addr) any
	// AddrSelect è l'espressione SQL che legge un indirizzo dalla colonna.
	AddrSelect(col string) string
	// ScanAddr converte il valore letto da AddrSelect in un indirizzo.
	ScanAddr(v any) (ipaddr.Addr, error)
	// InNetwork restituisce la condizione "col dentro la rete" e i suoi argomenti,
	// con segnaposto a partire da next.
	InNetwork(col string, p netip.Prefix, next int) (string, []any)
	// Bool converte un booleano nel valore da passare alla query.
	Bool(b bool) any
	// TimeArg converte una data nel valore da passare alla query (sempre UTC).
	TimeArg(t time.Time) any
}

// ScanTime converte una data letta dal database, qualunque sia il dialetto.
func ScanTime(v any) (time.Time, error) {
	switch t := v.(type) {
	case time.Time:
		return t.UTC(), nil
	case string:
		return time.Parse(time.RFC3339Nano, t)
	case []byte:
		return time.Parse(time.RFC3339Nano, string(t))
	case nil:
		return time.Time{}, nil
	}
	return time.Time{}, fmt.Errorf("tipo data inatteso %T", v)
}

// --- SQLite ---

type sqliteDialect struct{}

func (sqliteDialect) Name() string          { return "sqlite" }
func (sqliteDialect) Driver() string        { return "sqlite" }
func (sqliteDialect) GooseDialect() string  { return "sqlite3" }
func (sqliteDialect) MigrationsDir() string { return "migrations/sqlite" }
func (sqliteDialect) Ph(int) string         { return "?" }
func (sqliteDialect) AddrArg(a ipaddr.Addr) any {
	return a.Bytes16()
}
func (sqliteDialect) AddrSelect(col string) string        { return col }
func (sqliteDialect) ScanAddr(v any) (ipaddr.Addr, error) { return scanBytes(v) }
func (sqliteDialect) InNetwork(col string, p netip.Prefix, _ int) (string, []any) {
	s, e := ipaddr.Range(p)
	return col + " BETWEEN ? AND ?", []any{s, e}
}

// sqliteTime ha larghezza fissa: in SQLite le date sono testo e devono
// ordinarsi come date (RFC3339Nano toglie gli zeri finali e sbaglia l'ordine).
const sqliteTime = "2006-01-02T15:04:05.000000000Z07:00"

func (sqliteDialect) TimeArg(t time.Time) any { return t.UTC().Format(sqliteTime) }
func (sqliteDialect) Bool(b bool) any {
	if b {
		return 1
	}
	return 0
}

// --- MySQL / MariaDB ---

type mysqlDialect struct{}

func (mysqlDialect) Name() string          { return "mysql" }
func (mysqlDialect) Driver() string        { return "mysql" }
func (mysqlDialect) GooseDialect() string  { return "mysql" }
func (mysqlDialect) MigrationsDir() string { return "migrations/mysql" }
func (mysqlDialect) Ph(int) string         { return "?" }
func (mysqlDialect) AddrArg(a ipaddr.Addr) any {
	return a.Bytes16()
}
func (mysqlDialect) AddrSelect(col string) string        { return col }
func (mysqlDialect) ScanAddr(v any) (ipaddr.Addr, error) { return scanBytes(v) }
func (mysqlDialect) InNetwork(col string, p netip.Prefix, _ int) (string, []any) {
	s, e := ipaddr.Range(p)
	return col + " BETWEEN ? AND ?", []any{s, e}
}
func (mysqlDialect) Bool(b bool) any         { return b }
func (mysqlDialect) TimeArg(t time.Time) any { return t.UTC() }

// --- PostgreSQL ---

type postgresDialect struct{}

func (postgresDialect) Name() string          { return "postgres" }
func (postgresDialect) Driver() string        { return "pgx" }
func (postgresDialect) GooseDialect() string  { return "postgres" }
func (postgresDialect) MigrationsDir() string { return "migrations/postgres" }
func (postgresDialect) Ph(n int) string       { return "$" + strconv.Itoa(n) }
func (postgresDialect) AddrArg(a ipaddr.Addr) any {
	return a.String()
}
func (postgresDialect) AddrSelect(col string) string { return "host(" + col + ")" }
func (postgresDialect) ScanAddr(v any) (ipaddr.Addr, error) {
	var s string
	switch t := v.(type) {
	case string:
		s = t
	case []byte:
		s = string(t)
	default:
		return ipaddr.Addr{}, fmt.Errorf("tipo indirizzo inatteso %T", v)
	}
	a, _, err := ipaddr.Parse(s)
	return a, err
}
func (postgresDialect) InNetwork(col string, p netip.Prefix, next int) (string, []any) {
	return col + " << $" + strconv.Itoa(next) + "::cidr", []any{p.String()}
}
func (postgresDialect) Bool(b bool) any         { return b }
func (postgresDialect) TimeArg(t time.Time) any { return t.UTC() }

func scanBytes(v any) (ipaddr.Addr, error) {
	b, ok := v.([]byte)
	if !ok {
		return ipaddr.Addr{}, fmt.Errorf("tipo indirizzo inatteso %T", v)
	}
	return ipaddr.FromBytes16(b)
}

// ParseDSN riconosce il database dalla stringa di connessione:
//
//	sqlite:///percorso/netdesk.db   oppure un percorso che termina in .db
//	mysql://utente:password@tcp(host:3306)/netdesk
//	postgres://utente:password@host:5432/netdesk
//
// Restituisce il dialetto e la DSN nel formato atteso dal driver.
func ParseDSN(dsn string) (Dialect, string, error) {
	switch {
	case strings.HasPrefix(dsn, "sqlite://"):
		path := strings.TrimPrefix(dsn, "sqlite://")
		return sqliteDialect{}, sqlitePragmas(path), nil
	case strings.HasPrefix(dsn, "mysql://"):
		d := strings.TrimPrefix(dsn, "mysql://")
		if !strings.Contains(d, "parseTime=") {
			sep := "?"
			if strings.Contains(d, "?") {
				sep = "&"
			}
			d += sep + "parseTime=true&loc=UTC"
		}
		return mysqlDialect{}, d, nil
	case strings.HasPrefix(dsn, "postgres://"), strings.HasPrefix(dsn, "postgresql://"):
		return postgresDialect{}, dsn, nil
	case strings.HasSuffix(dsn, ".db"), strings.HasSuffix(dsn, ".sqlite"), dsn == ":memory:":
		return sqliteDialect{}, sqlitePragmas(dsn), nil
	}
	return nil, "", fmt.Errorf("database non riconosciuto in %q (usa sqlite://, mysql:// o postgres://)", redact(dsn))
}

func sqlitePragmas(path string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
}

// redact nasconde la password in una DSN, per i messaggi di errore e i log.
func redact(dsn string) string {
	at := strings.LastIndex(dsn, "@")
	if at < 0 {
		return dsn
	}
	start := strings.Index(dsn, "://")
	if start < 0 {
		start = 0
	} else {
		start += 3
	}
	creds := dsn[start:at]
	if i := strings.Index(creds, ":"); i >= 0 {
		return dsn[:start] + creds[:i] + ":***" + dsn[at:]
	}
	return dsn
}

// RedactDSN nasconde la password di una DSN, per mostrarla all'utente.
func RedactDSN(dsn string) string { return redact(dsn) }
