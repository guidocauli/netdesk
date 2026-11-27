// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package dbsetup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-sql-driver/mysql"

	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/store"
)

// Credenziali dell'amministratore del database nell'archivio cifrato
// (credentials.file): si aprono con la passphrase o con il file di chiave.
const (
	AdminCredential = "database-admin"
	AdminKind       = "dbadmin"
)

// Account di cui si può cambiare la password.
const (
	AccountNetDesk = "netdesk" // l'utente con cui NetDesk lavora (nella DSN)
	AccountAdmin   = "admin"   // l'amministratore salvato
)

// AdminEntry è la credenziale dell'amministratore di un piano.
func AdminEntry(p Plan) creds.Entry {
	e := creds.Entry{Kind: AdminKind, Username: p.AdminUser, Secret: p.AdminPassword,
		Extra: map[string]string{"driver": p.Driver, "host": p.Host, "port": strconv.Itoa(p.Port)}}
	if p.TLS != "" {
		e.Extra["tls"] = p.TLS
	}
	if p.Driver == MySQL && p.UserHost != "" {
		e.Extra["user_host"] = p.UserHost
	}
	return e
}

// SaveAdmin salva (o sostituisce) le credenziali dell'amministratore
// nell'archivio cifrato, creandolo se non esiste.
func SaveAdmin(file string, key creds.Key, e creds.Entry) error {
	v, err := creds.Load(file, key)
	if err != nil {
		return err
	}
	v.Entries[AdminCredential] = e
	return creds.Save(file, key, v)
}

// LoadAdmin legge le credenziali dell'amministratore; nil se non sono salvate.
func LoadAdmin(file string, key creds.Key) (*creds.Entry, error) {
	v, err := creds.Load(file, key)
	if err != nil {
		return nil, err
	}
	e, ok := v.Entries[AdminCredential]
	if !ok {
		return nil, nil
	}
	return &e, nil
}

// PlanFromDSN ricostruisce server, database e utente da una DSN mysql:// o
// postgres://.
func PlanFromDSN(dsn string) (Plan, error) {
	var p Plan
	switch {
	case strings.HasPrefix(dsn, "mysql://"):
		c, err := mysql.ParseDSN(strings.TrimPrefix(dsn, "mysql://"))
		if err != nil {
			return p, err
		}
		host, port, err := net.SplitHostPort(c.Addr)
		if err != nil {
			host, port = c.Addr, "3306"
		}
		p = Plan{Driver: MySQL, Host: host, Name: c.DBName, User: c.User, Password: c.Passwd, TLS: c.TLSConfig}
		p.Port, _ = strconv.Atoi(port)
	case strings.HasPrefix(dsn, "postgres://"), strings.HasPrefix(dsn, "postgresql://"):
		u, err := url.Parse(dsn)
		if err != nil {
			return p, errors.New("DSN PostgreSQL non valida")
		}
		pw, _ := u.User.Password()
		p = Plan{Driver: Postgres, Host: u.Hostname(), Name: strings.TrimPrefix(u.Path, "/"), User: u.User.Username(), Password: pw,
			TLS: u.Query().Get("sslmode")}
		p.Port, _ = strconv.Atoi(u.Port())
		if p.Port == 0 {
			p.Port = 5432
		}
	default:
		return p, errors.New("il database in uso non ha password da cambiare (SQLite è un file: lo proteggono i permessi)")
	}
	return p, nil
}

// PasswordChange descrive un cambio di password.
type PasswordChange struct {
	Account     string // AccountNetDesk o AccountAdmin
	NewPassword string
	Admin       creds.Entry // amministratore con cui fare il cambio
	// Key sblocca l'archivio cifrato: serve per aggiornare l'amministratore
	// salvato (o per salvarlo con SaveAdmin).
	Key       creds.Key
	SaveAdmin bool // salva (o aggiorna) l'amministratore nell'archivio
}

// ChangePassword cambia sul server la password di un account del database
// in uso e la registra dove serve: nella DSN della configurazione per
// l'utente di NetDesk, nell'archivio cifrato per l'amministratore. Se la
// registrazione non riesce, rimette la password di prima sul server.
func ChangePassword(ctx context.Context, cfgPath string, c PasswordChange, step func(string, ...any)) error {
	if step == nil {
		step = func(string, ...any) {}
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	p, err := PlanFromDSN(cfg.Database.DSN)
	if err != nil {
		return err
	}
	if c.Admin.Username == "" || c.Admin.Secret == "" {
		return errors.New("servono le credenziali dell'amministratore")
	}
	if d := c.Admin.Extra["driver"]; d != "" && (d != p.Driver || c.Admin.Extra["host"] != p.Host) {
		return fmt.Errorf("le credenziali salvate sono di %s su %s, il database in uso è %s su %s", d, c.Admin.Extra["host"], p.Driver, p.Host)
	}
	if c.NewPassword == "" || strings.ContainsRune(c.NewPassword, 0) {
		return errors.New("nuova password vuota o non valida")
	}
	p.AdminUser, p.AdminPassword, p.UserHost = c.Admin.Username, c.Admin.Secret, c.Admin.Extra["user_host"]
	var target, oldPass string
	switch c.Account {
	case AccountNetDesk:
		target, oldPass = p.User, p.Password
	case AccountAdmin:
		target, oldPass = p.AdminUser, p.AdminPassword
	default:
		return fmt.Errorf("account sconosciuto %q", c.Account)
	}
	if c.NewPassword == oldPass {
		return errors.New("la nuova password è uguale a quella attuale")
	}
	if c.Account == AccountAdmin && !c.SaveAdmin {
		return errors.New("cambiando la password dell'amministratore va aggiornata anche quella salvata: serve SaveAdmin")
	}
	if c.SaveAdmin {
		// Prima di toccare il server: l'archivio si deve poter aprire.
		if err := c.Key.Check(); err != nil {
			return fmt.Errorf("archivio delle credenziali: %w", err)
		}
		if _, err := creds.Load(cfg.Credentials.File, c.Key); err != nil {
			return fmt.Errorf("archivio delle credenziali: %w", err)
		}
	}
	if err := alterPassword(ctx, p, c.Account, c.NewPassword); err != nil {
		return err
	}
	step("password di %s cambiata sul server", target)
	revert := func(cause error) error {
		back := p
		if c.Account == AccountAdmin {
			back.AdminPassword = c.NewPassword
		}
		if rerr := alterPassword(ctx, back, c.Account, oldPass); rerr != nil {
			return fmt.Errorf("%w; ATTENZIONE: non è stato possibile rimettere la password di prima (%v): sul server può essere valida la nuova password, che non è stata registrata", cause, rerr)
		}
		step("password di prima rimessa sul server")
		return cause
	}
	// Verifica: ci si collega con la nuova password.
	np := p
	switch c.Account {
	case AccountNetDesk:
		np.Password = c.NewPassword
		st, err := store.Open(np.DSN())
		if err != nil {
			return revert(fmt.Errorf("verifica della nuova password: %w", err))
		}
		st.Close()
	case AccountAdmin:
		np.AdminPassword = c.NewPassword
		if err := pingAdmin(ctx, np); err != nil {
			return revert(fmt.Errorf("verifica della nuova password: %w", err))
		}
	}
	step("accesso con la nuova password verificato")
	// Registrazione.
	if failPersist != nil {
		if err := failPersist(); err != nil {
			return revert(err)
		}
	}
	if c.Account == AccountNetDesk {
		dsn := withPassword(cfg.Database.DSN, np)
		if _, err := config.SetDSN(cfgPath, dsn); err != nil {
			return revert(fmt.Errorf("configurazione non aggiornata: %w", err))
		}
		step("configurazione aggiornata: %s", cfgPath)
	}
	if c.SaveAdmin {
		e := c.Admin
		if c.Account == AccountAdmin {
			e.Secret = c.NewPassword
		}
		if e.Extra == nil {
			e.Extra = AdminEntry(np).Extra
		}
		if err := SaveAdmin(cfg.Credentials.File, c.Key, e); err != nil {
			if c.Account == AccountNetDesk {
				// La DSN è già scritta: la password resta cambiata, si segnala.
				return fmt.Errorf("password cambiata e configurazione aggiornata, ma credenziali dell'amministratore non salvate: %w", err)
			}
			return revert(fmt.Errorf("credenziali dell'amministratore non salvate: %w", err))
		}
		step("credenziali dell'amministratore salvate (cifrate)")
	}
	// Registro delle azioni del database di NetDesk (senza segreti).
	if st, err := store.Open(withPassword(cfg.Database.DSN, np)); err == nil {
		st.RecordAction(ctx, "cli:"+c.Admin.Username, "db.password", "db-user:"+target, map[string]any{"account": c.Account})
		st.Close()
	}
	return nil
}

// failPersist simula, nei test, un errore nella registrazione della nuova
// password (da root i permessi dei file non bastano a provocarlo).
var failPersist func() error

// withPassword sostituisce la password nella DSN, lasciando il resto.
func withPassword(dsn string, p Plan) string {
	switch p.Driver {
	case MySQL:
		c, err := mysql.ParseDSN(strings.TrimPrefix(dsn, "mysql://"))
		if err != nil {
			return p.DSN()
		}
		c.Passwd = p.Password
		return "mysql://" + c.FormatDSN()
	case Postgres:
		u, err := url.Parse(dsn)
		if err != nil {
			return p.DSN()
		}
		u.User = url.UserPassword(p.User, p.Password)
		return u.String()
	}
	return dsn
}

func pingAdmin(ctx context.Context, p Plan) error {
	db, err := adminDB(p)
	if err != nil {
		return err
	}
	defer db.Close()
	return db.PingContext(ctx)
}

func adminDB(p Plan) (*sql.DB, error) {
	if p.Driver == MySQL {
		return sql.Open("mysql", p.mysqlConfig(p.AdminUser, p.AdminPassword, "").FormatDSN())
	}
	return sql.Open("pgx", p.pgURL(p.AdminUser, p.AdminPassword, "postgres"))
}

// alterPassword cambia la password con l'amministratore.
func alterPassword(ctx context.Context, p Plan, account, pw string) error {
	db, err := adminDB(p)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connessione come amministratore %s: %w", p.AdminUser, err)
	}
	switch p.Driver {
	case MySQL:
		var mode string
		if err := db.QueryRowContext(ctx, `SELECT @@SESSION.sql_mode`).Scan(&mode); err != nil {
			return err
		}
		lit := func(s string) string { return mysqlString(s, strings.Contains(mode, "NO_BACKSLASH_ESCAPES")) }
		if account == AccountAdmin {
			// ALTER USER CURRENT_USER() in MariaDB 10.11 non cambia nulla e
			// non dà errore: si usa il nome esplicito dell'account.
			var cu string
			if err := db.QueryRowContext(ctx, `SELECT CURRENT_USER()`).Scan(&cu); err != nil {
				return err
			}
			i := strings.LastIndex(cu, "@")
			if i < 0 {
				return fmt.Errorf("account corrente non riconosciuto: %q", cu)
			}
			_, err := db.ExecContext(ctx, `ALTER USER `+lit(cu[:i])+`@`+lit(cu[i+1:])+` IDENTIFIED BY `+lit(pw))
			return wrap(err, p.AdminUser)
		}
		if !identRe.MatchString(p.User) {
			return fmt.Errorf("nome utente non valido %q", p.User)
		}
		// Tutti gli host da cui l'utente può collegarsi.
		var hosts []string
		if rows, err := db.QueryContext(ctx, `SELECT host FROM mysql.user WHERE user = ?`, p.User); err == nil {
			for rows.Next() {
				var h string
				if rows.Scan(&h) == nil {
					hosts = append(hosts, h)
				}
			}
			rows.Close()
		}
		if len(hosts) == 0 {
			h := p.UserHost
			if h == "" {
				h = "%"
			}
			hosts = []string{h}
		}
		for _, h := range hosts {
			if _, err := db.ExecContext(ctx, `ALTER USER `+lit(p.User)+`@`+lit(h)+` IDENTIFIED BY `+lit(pw)); err != nil {
				return wrap(err, p.User)
			}
		}
		return nil
	case Postgres:
		var scs string
		if err := db.QueryRowContext(ctx, `SHOW standard_conforming_strings`).Scan(&scs); err != nil {
			return err
		}
		role, who := "CURRENT_USER", p.AdminUser
		if account == AccountNetDesk {
			if !identRe.MatchString(p.User) {
				return fmt.Errorf("nome utente non valido %q", p.User)
			}
			role, who = `"`+p.User+`"`, p.User
		}
		_, err := db.ExecContext(ctx, `ALTER ROLE `+role+` PASSWORD `+pgString(pw, scs == "on"))
		return wrap(err, who)
	}
	return errors.New("database non supportato")
}

func wrap(err error, user string) error {
	if err != nil {
		return fmt.Errorf("cambio della password di %s: %w", user, err)
	}
	return nil
}
