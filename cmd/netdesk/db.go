package main

// netdesk db: creazione guidata di un database vuoto e stato del database.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"

	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/dbsetup"
	"netdesk/internal/store"
)

const dbUsage = `uso: netdesk db <azione>
  create                       creazione guidata (domande sul terminale)
  create --driver sqlite --path FILE [--no-config]
  create --driver mysql|postgres --host HOST [--port N] [--name DB] [--user U]
         [--tls MODO] [--create-on-server --admin-user A [--save-admin]]
         [--user-host H] [--no-config]
                               senza domande; le password si leggono da
                               NETDESK_DB_PASSWORD e NETDESK_DB_ADMIN_PASSWORD
                               (mai in riga di comando), --generate-password ne
                               genera una per l'utente di NetDesk
                               --save-admin salva l'amministratore nell'archivio
                               cifrato delle credenziali (passphrase o key_file)
  password [--account netdesk|admin] [--generate] [--admin-user A] [--save-admin]
                               cambia sul server la password dell'utente di
                               NetDesk (e la DSN nella configurazione) o quella
                               dell'amministratore salvato; serve la passphrase
                               delle credenziali o il file di chiave. Nuova
                               password da NETDESK_DB_NEW_PASSWORD, dal
                               terminale o generata (--generate)
  status [--json]              database della configurazione: tipo, schema, contenuto
Il database viene creato vuoto (o riconosciuto se è già di NetDesk), lo schema
applicato e la DSN scritta nella configurazione (-c).`

// cmdDB gira prima del caricamento della configurazione, che può non esistere.
func cmdDB(ctx context.Context, cfgPath string, args []string) error {
	if len(args) == 0 {
		return usageError(dbUsage)
	}
	switch args[0] {
	case "create":
		return cmdDBCreate(ctx, cfgPath, args[1:])
	case "password":
		return cmdDBPassword(ctx, cfgPath, args[1:])
	case "status":
		fs := flag.NewFlagSet("db status", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() > 0 {
			return usageError(dbUsage)
		}
		return cmdDBStatus(ctx, cfgPath, *asJSON)
	}
	return usageError(dbUsage)
}

func cmdDBCreate(ctx context.Context, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("db create", flag.ContinueOnError)
	var p dbsetup.Plan
	fs.StringVar(&p.Driver, "driver", "", "sqlite, mysql o postgres")
	fs.StringVar(&p.Path, "path", "", "file SQLite")
	fs.StringVar(&p.Host, "host", "", "server")
	fs.IntVar(&p.Port, "port", 0, "porta")
	fs.StringVar(&p.Name, "name", "netdesk", "nome del database")
	fs.StringVar(&p.User, "user", "netdesk", "utente di NetDesk")
	fs.StringVar(&p.TLS, "tls", "", "PostgreSQL: sslmode; MySQL: false, preferred, true, skip-verify")
	fs.BoolVar(&p.CreateOnServer, "create-on-server", false, "crea database e utente con l'amministratore")
	fs.StringVar(&p.AdminUser, "admin-user", "", "amministratore del server")
	fs.StringVar(&p.UserHost, "user-host", "", "MySQL: host da cui l'utente si collega (predefinito %)")
	gen := fs.Bool("generate-password", false, "genera la password dell'utente di NetDesk")
	noConfig := fs.Bool("no-config", false, "non scrivere la DSN nella configurazione")
	saveAdmin := fs.Bool("save-admin", false, "salva l'amministratore nell'archivio cifrato delle credenziali")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return usageError(dbUsage)
	}
	writeConfig := !*noConfig
	if p.Driver == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("senza terminale servono le opzioni (--driver ...): netdesk db create --help")
		}
		var err error
		if p, writeConfig, *saveAdmin, err = dbWizard(cfgPath); err != nil {
			return err
		}
		if !writeConfig && p.Driver == "" {
			return nil // annullato
		}
	} else if p.Driver != dbsetup.SQLite {
		p.Password = os.Getenv("NETDESK_DB_PASSWORD")
		if *gen {
			if p.Password != "" {
				return errors.New("--generate-password e NETDESK_DB_PASSWORD sono alternativi")
			}
			p.Password = newPassword()
		}
		if p.Password == "" {
			return errors.New("manca la password dell'utente di NetDesk: NETDESK_DB_PASSWORD o --generate-password")
		}
		if p.CreateOnServer {
			p.AdminPassword = os.Getenv("NETDESK_DB_ADMIN_PASSWORD")
			if p.AdminPassword == "" && term.IsTerminal(int(os.Stdin.Fd())) {
				var err error
				if p.AdminPassword, err = readSecret("Password di " + p.AdminUser + ": "); err != nil {
					return err
				}
			}
		}
	}
	if *saveAdmin && !p.CreateOnServer {
		return errors.New("--save-admin serve solo con --create-on-server")
	}
	var key creds.Key
	var credFile string
	if *saveAdmin {
		// Prima di toccare il server: l'archivio si deve poter aprire.
		var keyFile string
		var err error
		if credFile, keyFile, err = config.CredentialsFor(cfgPath); err != nil {
			return err
		}
		cfg := config.Default()
		cfg.Credentials.File, cfg.Credentials.KeyFile = credFile, keyFile
		if key, err = credKey(cfg, true); err != nil {
			return err
		}
		if _, err := creds.Load(credFile, key); err != nil {
			return err
		}
	}
	res, err := dbsetup.Create(ctx, p, func(s string) { fmt.Println("  " + s) })
	if err != nil {
		return err
	}
	if *saveAdmin {
		if err := dbsetup.SaveAdmin(credFile, key, dbsetup.AdminEntry(p)); err != nil {
			fmt.Fprintln(os.Stderr, "attenzione: credenziali dell'amministratore non salvate:", err)
		} else {
			fmt.Printf("  credenziali di %s salvate (cifrate) in %s come %q\n", p.AdminUser, credFile, dbsetup.AdminCredential)
		}
	}
	if res.Existing {
		fmt.Println("database già di NetDesk: lo schema è aggiornato, nessun dato toccato")
	} else {
		fmt.Println("database vuoto pronto")
	}
	if !writeConfig {
		fmt.Println("configurazione non modificata; DSN da usare (database.dsn):")
		fmt.Println("  " + res.DSN)
		return nil
	}
	created, err := config.SetDSN(cfgPath, res.DSN)
	if err != nil {
		return fmt.Errorf("database pronto, ma configurazione non scritta: %w", err)
	}
	if created {
		fmt.Println("configurazione creata:", cfgPath)
	} else {
		fmt.Println("configurazione aggiornata:", cfgPath)
	}
	fmt.Println("prossimi passi: aggiungere le sorgenti in", cfgPath, "e poi netdesk scan all (guida: netdesk help avvio-rapido)")
	return nil
}

// newPassword genera una password di 24 caratteri senza simboli ambigui.
func newPassword() string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 24)
	rand.Read(b)
	for i := range b {
		b[i] = chars[int(b[i])%len(chars)]
	}
	return string(b)
}

// --- domande sul terminale ---

type asker struct {
	r   *bufio.Reader
	out io.Writer
}

func (a asker) ask(q, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(a.out, "%s [%s]: ", q, def)
	} else {
		fmt.Fprintf(a.out, "%s: ", q)
	}
	line, err := a.r.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def, nil
	}
	return line, nil
}

func (a asker) yes(q string, def bool) (bool, error) {
	d := "s/N"
	if def {
		d = "S/n"
	}
	for {
		v, err := a.ask(q+" ("+d+")", "")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(v) {
		case "":
			return def, nil
		case "s", "si", "sì", "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
	}
}

func (a asker) choose(q string, options []string, def int) (int, error) {
	fmt.Fprintln(a.out, q)
	for i, o := range options {
		fmt.Fprintf(a.out, "  %d) %s\n", i+1, o)
	}
	for {
		v, err := a.ask("Scelta", strconv.Itoa(def+1))
		if err != nil {
			return 0, err
		}
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
	}
}

// dbWizard fa le domande e restituisce il piano. Un piano con Driver vuoto
// significa che l'utente ha annullato.
func dbWizard(cfgPath string) (dbsetup.Plan, bool, bool, error) {
	a := asker{r: bufio.NewReader(os.Stdin), out: os.Stdout}
	var p dbsetup.Plan
	saveAdmin := false
	fmt.Println("Creazione di un database per NetDesk")
	fmt.Println()
	kinds := []string{dbsetup.SQLite, dbsetup.MySQL, dbsetup.Postgres}
	k, err := a.choose("Tipo di database:", []string{
		"SQLite: un file locale, per uso personale o per un solo server",
		"MySQL / MariaDB: server condiviso",
		"PostgreSQL: server condiviso (tipi nativi per indirizzi e reti)",
	}, 0)
	if err != nil {
		return p, false, false, err
	}
	p.Driver = kinds[k]
	if p.Driver == dbsetup.SQLite {
		def := config.Default().Database.DSN
		if c, err := config.Load(cfgPath); err == nil && strings.HasPrefix(c.Database.DSN, "sqlite://") {
			def = c.Database.DSN
		}
		if p.Path, err = a.ask("File del database", strings.TrimPrefix(def, "sqlite://")); err != nil {
			return p, false, false, err
		}
	} else {
		if p.Host, err = a.ask("Server", "localhost"); err != nil {
			return p, false, false, err
		}
		port, err := a.ask("Porta", strconv.Itoa(dbsetup.DefaultPort(p.Driver)))
		if err != nil {
			return p, false, false, err
		}
		if p.Port, err = strconv.Atoi(port); err != nil {
			return p, false, false, fmt.Errorf("porta non valida %q", port)
		}
		if p.Name, err = a.ask("Nome del database", "netdesk"); err != nil {
			return p, false, false, err
		}
		if p.User, err = a.ask("Utente di NetDesk", "netdesk"); err != nil {
			return p, false, false, err
		}
		pw, err := readSecret("Password dell'utente (Invio = generata): ")
		if err != nil {
			return p, false, false, err
		}
		if pw == "" {
			pw = newPassword()
			fmt.Println("  password generata: resterà solo nella configurazione (permessi 0600)")
		} else if pw2, err := readSecret("Ripeti la password: "); err != nil {
			return p, false, false, err
		} else if pw != pw2 {
			return p, false, false, errors.New("le password non coincidono")
		}
		p.Password = pw
		if p.Driver == dbsetup.Postgres {
			p.TLS, err = a.ask("Connessione cifrata, sslmode (disable, prefer, require, verify-full)", "prefer")
		} else {
			p.TLS, err = a.ask("Connessione cifrata, tls (false, preferred, true, skip-verify)", "preferred")
		}
		if err != nil {
			return p, false, false, err
		}
		if p.CreateOnServer, err = a.yes("Creare database e utente sul server con un amministratore?", true); err != nil {
			return p, false, false, err
		}
		if p.CreateOnServer {
			def := "root"
			if p.Driver == dbsetup.Postgres {
				def = "postgres"
			}
			if p.AdminUser, err = a.ask("Amministratore", def); err != nil {
				return p, false, false, err
			}
			if p.AdminPassword, err = readSecret("Password dell'amministratore: "); err != nil {
				return p, false, false, err
			}
			fmt.Println("  la password dell'amministratore si può salvare cifrata nell'archivio delle")
			fmt.Println("  credenziali (passphrase o file di chiave): serve per cambiare poi le password")
			if saveAdmin, err = a.yes("Salvarla?", false); err != nil {
				return p, false, false, err
			}
		}
	}
	if err := p.Validate(); err != nil {
		return p, false, false, err
	}
	fmt.Println()
	fmt.Println("Riepilogo:")
	fmt.Println("  database:", store.RedactDSN(p.DSN()))
	if p.CreateOnServer {
		fmt.Printf("  sul server: crea (se mancano) il database %s e l'utente %s, come %s\n", p.Name, p.User, p.AdminUser)
		if saveAdmin {
			fmt.Println("  amministratore: salvato cifrato nell'archivio delle credenziali")
		}
	}
	writeConfig := true
	if c, err := config.Load(cfgPath); err == nil {
		if _, err := os.Stat(cfgPath); err == nil {
			fmt.Println("  configurazione:", cfgPath, "(ora usa", store.RedactDSN(c.Database.DSN)+")")
		} else {
			fmt.Println("  configurazione: nuova,", cfgPath)
		}
	}
	if writeConfig, err = a.yes("Scrivere la DSN nella configurazione?", true); err != nil {
		return p, false, false, err
	}
	ok, err := a.yes("Procedere?", true)
	if err != nil || !ok {
		fmt.Println("annullato")
		return dbsetup.Plan{}, false, false, err
	}
	return p, writeConfig, saveAdmin, nil
}

// --- stato ---

func cmdDBStatus(ctx context.Context, cfgPath string, asJSON bool) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Database.DSN)
	if err != nil {
		return fmt.Errorf("%w (per crearlo: netdesk db create)", err)
	}
	defer st.Close()
	v, err := st.SchemaVersion()
	if err != nil {
		return err
	}
	out := map[string]any{"driver": st.D.Name(), "dsn": store.RedactDSN(cfg.Database.DSN), "schema_version": v,
		"schema_latest": store.LatestSchema(), "config": cfgPath}
	if v > 0 {
		a, i, sc, err := st.Counts(ctx)
		if err != nil {
			return err
		}
		out["assets"], out["ips"], out["scans"] = a, i, sc
	}
	if asJSON {
		return printJSON(out)
	}
	fmt.Printf("configurazione: %s\ndatabase: %s (%s)\n", cfgPath, out["dsn"], out["driver"])
	switch latest := store.LatestSchema(); {
	case v == 0:
		fmt.Println("schema: assente (netdesk migrate o netdesk db create)")
	case v < latest:
		fmt.Printf("schema: versione %d, da aggiornare alla %d (netdesk migrate)\n", v, latest)
	default:
		fmt.Printf("schema: versione %d (aggiornato)\n", v)
	}
	if v > 0 {
		fmt.Printf("contenuto: %d asset, %d indirizzi IP, %d scansioni\n", out["assets"], out["ips"], out["scans"])
	}
	return nil
}

// --- cambio password ---

func cmdDBPassword(ctx context.Context, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("db password", flag.ContinueOnError)
	account := fs.String("account", dbsetup.AccountNetDesk, "netdesk (utente di NetDesk) o admin (amministratore salvato)")
	gen := fs.Bool("generate", false, "genera la nuova password")
	adminUser := fs.String("admin-user", "", "amministratore, se non è salvato nell'archivio")
	saveAdmin := fs.Bool("save-admin", false, "salva l'amministratore nell'archivio cifrato")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return usageError(dbUsage)
	}
	if *account != dbsetup.AccountNetDesk && *account != dbsetup.AccountAdmin {
		return usageError(dbUsage)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if _, err := dbsetup.PlanFromDSN(cfg.Database.DSN); err != nil {
		return err
	}
	// Il codice di sicurezza: passphrase o file di chiave dell'archivio.
	key, err := credKey(cfg, false)
	if err != nil {
		return err
	}
	saved, err := dbsetup.LoadAdmin(cfg.Credentials.File, key)
	if err != nil {
		return err
	}
	c := dbsetup.PasswordChange{Account: *account, Key: key, SaveAdmin: *saveAdmin}
	switch {
	case saved != nil && (*adminUser == "" || *adminUser == saved.Username):
		c.Admin = *saved
		c.SaveAdmin = true // si tiene aggiornato
		fmt.Printf("amministratore: %s (salvato)\n", saved.Username)
	case *account == dbsetup.AccountAdmin:
		return errors.New("nessun amministratore salvato: salvalo con netdesk db password --admin-user A --save-admin (o db create --save-admin)")
	default:
		if *adminUser == "" {
			return errors.New("nessun amministratore salvato: indica --admin-user (password da NETDESK_DB_ADMIN_PASSWORD o dal terminale)")
		}
		pw := os.Getenv("NETDESK_DB_ADMIN_PASSWORD")
		if pw == "" {
			if !term.IsTerminal(int(os.Stdin.Fd())) {
				return errors.New("manca la password dell'amministratore: NETDESK_DB_ADMIN_PASSWORD")
			}
			if pw, err = readSecret("Password di " + *adminUser + ": "); err != nil {
				return err
			}
		}
		c.Admin = creds.Entry{Kind: dbsetup.AdminKind, Username: *adminUser, Secret: pw}
	}
	// Nuova password.
	switch c.NewPassword = os.Getenv("NETDESK_DB_NEW_PASSWORD"); {
	case *gen && c.NewPassword != "":
		return errors.New("--generate e NETDESK_DB_NEW_PASSWORD sono alternativi")
	case *gen:
		c.NewPassword = newPassword()
	case c.NewPassword == "":
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("manca la nuova password: NETDESK_DB_NEW_PASSWORD o --generate")
		}
		if c.NewPassword, err = readSecret("Nuova password: "); err != nil {
			return err
		}
		pw2, err := readSecret("Ripeti la nuova password: ")
		if err != nil {
			return err
		}
		if pw2 != c.NewPassword {
			return errors.New("le password non coincidono")
		}
	}
	if err := dbsetup.ChangePassword(ctx, cfgPath, c, func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) }); err != nil {
		return err
	}
	switch {
	case *account == dbsetup.AccountAdmin:
		fmt.Println("password dell'amministratore cambiata e salvata (cifrata)")
		return nil
	case *gen:
		fmt.Println("password dell'utente di NetDesk cambiata: generata, è solo nella configurazione (permessi 0600)")
	default:
		fmt.Println("password dell'utente di NetDesk cambiata")
	}
	fmt.Println("i servizi NetDesk già avviati (netdesk serve, timer) vanno riavviati per usare la nuova DSN")
	return nil
}
