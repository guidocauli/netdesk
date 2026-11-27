// NetDesk - Guido Cauli <guido.cauli@gmail.com>
//
// Mappatura completa della rete: inventario, riconciliazione, evidenze
// ISO 27001 e gestione. Questo è il punto d'ingresso a riga di comando.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"netdesk/internal/api"
	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
	"netdesk/internal/ops"
	"netdesk/internal/store"
	"netdesk/internal/version"
)

const usage = `%s

Uso: netdesk [-c file.yaml] <comando> [opzioni]

Comandi:
  init                 crea la configurazione di esempio nella cartella predefinita
  migrate              crea o aggiorna lo schema del database
  db create            crea un database vuoto (SQLite, MySQL/MariaDB, PostgreSQL)
                       con una procedura guidata e lo scrive nella configurazione
  db password          cambia la password dell'utente di NetDesk o dell'amministratore
                       (serve la passphrase delle credenziali o il file di chiave)
  db status [--json]   database in uso: tipo, versione dello schema, contenuto
  creds keygen [file]  crea il file di chiave per la modalità server (0600)
  creds list           elenca le credenziali (senza segreti)
  creds set <nome> --kind K [--user U] [--extra k=v ...]
                       aggiunge o sostituisce una credenziale
  creds rm <nome>      rimuove una credenziale
  networks sync|list|add|edit|rm
                       reti: importa quelle della configurazione, elenca, gestisce
                       quelle dichiarate a mano (netdesk networks per i dettagli)
  scan <sorgente|all>  esegue la raccolta e poi la riconciliazione
  reconcile            confronta sorgenti e DNS e aggiorna i finding
  findings [--state S] [--all] [--rule R] [--json]
                       report delle incongruenze (orfani DNS, PTR errati, asset senza
                       DNS, IP sconosciuti, doppioni...); S: open (predefinito),
                       accepted, active, closed, all
  finding accept <id> --note "motivo" [--until AAAA-MM-GG]
  finding unaccept <id>
                       accetta il rischio di un'incongruenza o revoca l'accettazione
  asset show|edit|confirm|retire|reactivate|merge|split|distinct ...
                       gestione degli asset (netdesk asset per i dettagli)
  vulns update|check|list|status|self
                       vulnerabilità note (CVE) dei pacchetti degli asset e di
                       NetDesk stesso (netdesk vulns per i dettagli)
  actions [--limit N] [--target T] [--json]
                       registro delle azioni di gestione
  help [argomento]     guida in linea (netdesk help per l'elenco)
  ips [filtri]         elenca gli indirizzi (--family 4|6 --network CIDR
                       --vlan N --scope S --link-local --kind K --json)
  vlans [--vlan N] [--json]
                       VLAN della rete; con --vlan le porte e le schede che ne fanno parte
  vxlan [--json]       VNI VXLAN per VTEP, con VLAN, VRF e VTEP remoti
  links [--method M] [--json]
                       collegamenti L2 (lldp, cdp, fdb) tra porte e dispositivi
  prune                applica la retention alle osservazioni grezze
  serve [--no-web]     avvia la REST API e, salvo --no-web o api.web: false,
                       l'interfaccia web (la GUI nativa è netdesk-gui)
  version              mostra la versione

Variabili d'ambiente:
  NETDESK_HOME         cartella di configurazione
  NETDESK_PASSPHRASE   passphrase delle credenziali (sconsigliata: preferire il prompt
                       o il file di chiave)
  NETDESK_DB_PASSWORD, NETDESK_DB_ADMIN_PASSWORD, NETDESK_DB_NEW_PASSWORD
                       password per netdesk db create e db password senza domande

Report bugs to: %s
`

func main() {
	log.SetFlags(0)
	log.SetPrefix("netdesk: ")
	cfgPath := flag.String("c", config.Path(), "file di configurazione")
	flag.Usage = func() { fmt.Fprintf(os.Stderr, usage, version.Banner(), version.Author) }
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Println(version.Banner())
		return
	}
	if args[0] == "help" || args[0] == "--help" {
		check(cmdHelp(os.Stdout, args[1:]))
		return
	}
	if args[0] == "init" {
		check(cmdInit(*cfgPath))
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if args[0] == "db" {
		// Prima della configurazione: può non esistere ancora.
		check(cmdDB(ctx, *cfgPath, args[1:]))
		return
	}
	cfg, err := config.Load(*cfgPath)
	check(err)

	switch args[0] {
	case "migrate":
		st := openStore(cfg, false)
		defer st.Close()
		check(st.Migrate())
		v, _ := st.SchemaVersion()
		fmt.Printf("schema %s alla versione %d\n", st.D.Name(), v)
	case "creds":
		check(cmdCreds(cfg, args[1:]))
	case "asset":
		check(cmdAsset(ctx, cfg, args[1:]))
	case "finding":
		check(cmdFinding(ctx, cfg, args[1:]))
	case "actions":
		check(cmdActions(ctx, cfg, args[1:]))
	case "vulns":
		check(cmdVulns(ctx, cfg, args[1:]))
	case "networks":
		if len(args) < 2 || args[1] != "sync" {
			check(cmdNetworks(ctx, cfg, args[1:]))
			return
		}
		st := openStore(cfg, true)
		defer st.Close()
		_, err := ops.SyncNetworks(ctx, cfg, st, printLine)
		check(err)
	case "scan":
		if len(args) < 2 {
			log.Fatal("uso: netdesk scan <sorgente|all>")
		}
		check(cmdScan(ctx, cfg, args[1]))
	case "ips":
		check(cmdIPs(ctx, cfg, args[1:]))
	case "reconcile":
		st := openStore(cfg, true)
		defer st.Close()
		check(runReconcile(ctx, cfg, st))
	case "findings":
		check(cmdFindings(ctx, cfg, args[1:]))
	case "links":
		check(cmdLinks(ctx, cfg, args[1:]))
	case "vlans":
		check(cmdVLANs(ctx, cfg, args[1:]))
	case "vxlan":
		check(cmdVXLAN(ctx, cfg, args[1:]))
	case "prune":
		st := openStore(cfg, true)
		defer st.Close()
		_, err := ops.Prune(ctx, cfg, st, printLine, false)
		check(err)
	case "serve":
		check(cmdServe(ctx, cfg, args[1:]))
	default:
		flag.Usage()
		os.Exit(2)
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func openStore(cfg *config.Config, migrate bool) *store.Store {
	if strings.HasPrefix(cfg.Database.DSN, "sqlite://") {
		os.MkdirAll(filepath.Dir(strings.TrimPrefix(cfg.Database.DSN, "sqlite://")), 0o700)
	}
	st, err := store.Open(cfg.Database.DSN)
	check(err)
	if strings.HasPrefix(cfg.Database.DSN, "sqlite://") {
		// L'inventario della rete non deve essere leggibile da altri utenti.
		db := strings.SplitN(strings.TrimPrefix(cfg.Database.DSN, "sqlite://"), "?", 2)[0]
		for _, f := range []string{db, db + "-wal", db + "-shm"} {
			os.Chmod(f, 0o600)
		}
	}
	if migrate {
		check(st.Migrate())
	}
	st.Correlation = cfg.Correlation
	st.Vulns = store.VulnPolicy{MinSeverity: cfg.Vulns.MinSeverity, IncludeUnfixed: cfg.Vulns.IncludeUnfixed}
	return st
}

func cmdInit(path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s esiste già", path)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(config.NewFileContent(dir)), 0o600); err != nil {
		return err
	}
	fmt.Println("configurazione creata:", path)
	return nil
}

// --- credenziali ---

func credKey(cfg *config.Config, confirm bool) (creds.Key, error) {
	if cfg.Credentials.KeyFile != "" {
		return creds.Key{KeyFile: cfg.Credentials.KeyFile}, nil
	}
	if p := os.Getenv("NETDESK_PASSPHRASE"); p != "" {
		return creds.Key{Passphrase: p}, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return creds.Key{}, errors.New("serve una passphrase: usa un terminale, NETDESK_PASSPHRASE o credentials.key_file")
	}
	p, err := readSecret("Passphrase delle credenziali: ")
	if err != nil {
		return creds.Key{}, err
	}
	if confirm {
		if _, err := os.Stat(cfg.Credentials.File); errors.Is(err, os.ErrNotExist) {
			p2, err := readSecret("Ripeti la passphrase: ")
			if err != nil {
				return creds.Key{}, err
			}
			if p != p2 {
				return creds.Key{}, errors.New("le passphrase non coincidono")
			}
		}
	}
	return creds.Key{Passphrase: p}, nil
}

func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

func cmdCreds(cfg *config.Config, args []string) error {
	if len(args) == 0 {
		return errors.New("uso: netdesk creds keygen|list|set|rm")
	}
	switch args[0] {
	case "keygen":
		path := cfg.Credentials.KeyFile
		if len(args) > 1 {
			path = args[1]
		}
		if path == "" {
			path = filepath.Join(config.Dir(), "netdesk.key")
		}
		if err := creds.GenerateKeyFile(path); err != nil {
			return err
		}
		fmt.Println("file di chiave creato:", path)
		fmt.Println("impostalo in credentials.key_file e conservane una copia sicura")
		return nil
	case "list":
		k, err := credKey(cfg, false)
		if err != nil {
			return err
		}
		v, err := creds.Load(cfg.Credentials.File, k)
		if err != nil {
			return err
		}
		for _, n := range v.Names() {
			fmt.Printf("%-24s %s\n", n, v.Entries[n].Redact())
		}
		return nil
	case "set":
		fs := flag.NewFlagSet("creds set", flag.ContinueOnError)
		kind := fs.String("kind", "", "tipo: proxmox, vsphere, ldap, snmp, ssh, dns, opnsense")
		user := fs.String("user", "", "utente o token id")
		var extras extraFlags
		fs.Var(&extras, "extra", "chiave=valore aggiuntivo, ripetibile (es. auth_proto=SHA256, algorithm=hmac-sha512)")
		if len(args) < 2 {
			return errors.New("uso: netdesk creds set <nome> --kind K [--user U]")
		}
		name := args[1]
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if *kind == "" {
			return errors.New("--kind è obbligatorio")
		}
		k, err := credKey(cfg, true)
		if err != nil {
			return err
		}
		v, err := creds.Load(cfg.Credentials.File, k)
		if err != nil {
			return err
		}
		var secret string
		if term.IsTerminal(int(os.Stdin.Fd())) {
			secret, err = readSecret("Segreto (password, token o community): ")
		} else {
			// da pipe: una riga su stdin, mai in riga di comando
			secret, err = bufio.NewReader(os.Stdin).ReadString('\n')
			secret = strings.TrimRight(secret, "\r\n")
			if errors.Is(err, io.EOF) && secret != "" {
				err = nil
			}
		}
		if err != nil {
			return err
		}
		e := creds.Entry{Kind: *kind, Username: *user, Secret: secret}
		if len(extras) > 0 {
			e.Extra = map[string]string(extras)
		}
		// I segreti aggiuntivi (priv_secret) si chiedono come il segreto principale.
		if *kind == "snmp" && *user != "" && e.Extra["priv_secret"] == "" && term.IsTerminal(int(os.Stdin.Fd())) {
			ps, err := readSecret("Password di cifratura SNMPv3 (vuota = authNoPriv): ")
			if err != nil {
				return err
			}
			if ps != "" {
				if e.Extra == nil {
					e.Extra = map[string]string{}
				}
				e.Extra["priv_secret"] = ps
			}
		}
		v.Entries[name] = e
		if err := creds.Save(cfg.Credentials.File, k, v); err != nil {
			return err
		}
		fmt.Println("credenziale salvata:", name)
		return nil
	case "rm":
		if len(args) < 2 {
			return errors.New("uso: netdesk creds rm <nome>")
		}
		k, err := credKey(cfg, false)
		if err != nil {
			return err
		}
		v, err := creds.Load(cfg.Credentials.File, k)
		if err != nil {
			return err
		}
		if _, ok := v.Entries[args[1]]; !ok {
			return fmt.Errorf("credenziale %s inesistente", args[1])
		}
		delete(v.Entries, args[1])
		return creds.Save(cfg.Credentials.File, k, v)
	}
	return fmt.Errorf("sottocomando sconosciuto: %s", args[0])
}

// extraFlags raccoglie --extra chiave=valore ripetuti.
type extraFlags map[string]string

func (e *extraFlags) String() string { return "" }

func (e *extraFlags) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("--extra vuole chiave=valore, ricevuto %q", v)
	}
	if k == "priv_secret" {
		return errors.New("priv_secret non va in riga di comando: viene chiesto al prompt")
	}
	if *e == nil {
		*e = extraFlags{}
	}
	(*e)[k] = val
	return nil
}

// --- raccolta ---

func cmdScan(ctx context.Context, cfg *config.Config, which string) error {
	sources, err := ops.Select(cfg, which)
	if err != nil {
		return err
	}
	var vault *creds.Vault
	if ops.NeedsVault(sources) {
		k, err := credKey(cfg, false)
		if err != nil {
			return err
		}
		if vault, err = creds.Load(cfg.Credentials.File, k); err != nil {
			return err
		}
	}
	st := openStore(cfg, true)
	defer st.Close()
	_, err = ops.Scan(ctx, cfg, st, vault, sources, printLine)
	return err
}

// printLine stampa una riga di avanzamento delle operazioni.
func printLine(f string, a ...any) { fmt.Printf(f+"\n", a...) }

func runReconcile(ctx context.Context, cfg *config.Config, st *store.Store) error {
	_, err := ops.Reconcile(ctx, cfg, st, printLine)
	return err
}

func cmdFindings(ctx context.Context, cfg *config.Config, args []string) error {
	fs := flag.NewFlagSet("findings", flag.ContinueOnError)
	all := fs.Bool("all", false, "includi chiuse e accettate (come --state all)")
	state := fs.String("state", "", "open (predefinito), accepted, active, closed, all")
	rule := fs.String("rule", "", "solo una regola")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st := openStore(cfg, true)
	defer st.Close()
	f := store.FindingFilter{State: *state, Rule: *rule}
	if *all {
		f.State = store.FindingsAll
	}
	rows, err := st.ListFindings(ctx, f)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tGRAVITÀ\tREGOLA\tSOGGETTO\tDETTAGLIO\tAPERTO")
	for _, f := range rows {
		state := f.OpenedAt.Local().Format("2006-01-02 15:04")
		switch {
		case f.ClosedAt != nil:
			state += " (chiuso)"
		case f.Accepted:
			state += " (accettato: " + f.AckNote + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", f.ID, f.Severity, f.Rule, f.Subject, summary(f.Detail), state)
	}
	return tw.Flush()
}

func cmdVLANs(ctx context.Context, cfg *config.Config, args []string) error {
	fs := flag.NewFlagSet("vlans", flag.ContinueOnError)
	vlan := fs.Int("vlan", 0, "una sola VLAN, con i membri")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *vlan < 0 || *vlan > 4094 {
		return fmt.Errorf("VLAN non valida: %d", *vlan)
	}
	st := openStore(cfg, true)
	defer st.Close()
	rows, err := st.ListVLANs(ctx, *vlan)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(rows)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if *vlan == 0 {
		fmt.Fprintln(tw, "VLAN\tNOME\tAPPARATI\tMEMBRI\tRETI\tVNI")
		for _, v := range rows {
			fmt.Fprintf(tw, "%d\t%s\t%d\t%d\t%s\t%s\n", v.VLAN, strings.Join(v.Names, " / "), len(v.Devices), v.Count,
				strings.Join(v.Networks, " "), joinInts(v.VNIs))
		}
		return tw.Flush()
	}
	for _, v := range rows {
		fmt.Printf("VLAN %d  %s\n", v.VLAN, strings.Join(v.Names, " / "))
		fmt.Printf("  definita su: %s\n  reti: %s\n  VNI: %s\n\n", strings.Join(v.Devices, ", "),
			strings.Join(v.Networks, " "), joinInts(v.VNIs))
		fmt.Fprintln(tw, "ASSET\tTIPO\tINTERFACCIA\tMODO")
		for _, m := range v.Members {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Asset, m.Kind, m.Interface, m.Mode)
		}
	}
	return tw.Flush()
}

func cmdVXLAN(ctx context.Context, cfg *config.Config, args []string) error {
	fs := flag.NewFlagSet("vxlan", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st := openStore(cfg, true)
	defer st.Close()
	rows, err := st.ListVNIs(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(rows)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VNI\tVLAN\tVRF\tVTEP\tSORGENTE\tVTEP REMOTI\tRETI")
	for _, v := range rows {
		vlan := ""
		if v.VLAN > 0 {
			vlan = strconv.Itoa(v.VLAN)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", v.VNI, vlan, v.VRF, v.Device, v.SourceIP,
			strings.Join(v.RemoteVTEPs, " "), strings.Join(v.Networks, " "))
	}
	return tw.Flush()
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func joinInts(v []int) string {
	parts := make([]string, len(v))
	for i, x := range v {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, " ")
}

func cmdLinks(ctx context.Context, cfg *config.Config, args []string) error {
	fs := flag.NewFlagSet("links", flag.ContinueOnError)
	method := fs.String("method", "", "lldp, cdp o fdb")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st := openStore(cfg, true)
	defer st.Close()
	rows, err := st.ListLinks(ctx, *method)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DISPOSITIVO\tPORTA\t\tVERSO\tPORTA REMOTA\tMETODO\tVLAN")
	for _, r := range rows {
		vlan := ""
		if r.VLAN > 0 {
			vlan = strconv.Itoa(r.VLAN)
		}
		fmt.Fprintf(tw, "%s\t%s\t->\t%s\t%s\t%s\t%s\n", r.LocalAsset, r.LocalPort, r.RemoteAsset, r.RemotePort, r.Method, vlan)
	}
	return tw.Flush()
}

// summary rende leggibile il dettaglio JSON di un finding in una riga.
func summary(raw json.RawMessage) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	var parts []string
	for _, k := range []string{"name", "address", "addresses", "type", "value", "peer", "peer_value", "only_here", "only_peer",
		"vlan", "ptr", "forward", "last_seen", "source"} {
		if v, ok := m[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	return strings.Join(parts, " ")
}

func cmdIPs(ctx context.Context, cfg *config.Config, args []string) error {
	fs := flag.NewFlagSet("ips", flag.ContinueOnError)
	family := fs.Int("family", 0, "4 o 6")
	network := fs.String("network", "", "rete in CIDR")
	scope := fs.String("scope", "", "global, private, ula, link-local")
	ll := fs.Bool("link-local", false, "includi i link-local")
	kind := fs.String("kind", "", "tipo di asset (vm, physical, ...)")
	vlan := fs.Int("vlan", 0, "solo gli indirizzi della VLAN (rete o scheda access/native)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *family != 0 && *family != 4 && *family != 6 {
		return errors.New("--family deve essere 4 o 6")
	}
	st := openStore(cfg, true)
	defer st.Close()
	rows, err := st.ListIPs(ctx, model.IPFilter{Family: ipaddr.Family(*family), Network: *network,
		Scope: ipaddr.Scope(*scope), IncludeLinkLocal: *ll, AssetKind: model.AssetKind(*kind), VLAN: *vlan})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ASSET\tTIPO\tINTERFACCIA\tINDIRIZZO\tAMBITO\tPRIMARIO\tFONTE")
	for _, r := range rows {
		addr := r.Address
		if r.PrefixLen > 0 {
			addr = fmt.Sprintf("%s/%d", r.Address, r.PrefixLen)
		}
		prim := ""
		if r.IsPrimary {
			prim = "*"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.AssetName, r.AssetKind, r.Interface, addr, r.Scope, prim, r.Source)
	}
	return tw.Flush()
}

func cmdServe(ctx context.Context, cfg *config.Config, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	noWeb := fs.Bool("no-web", false, "solo REST API, senza interfaccia per il browser")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("serve: argomento inatteso %q", fs.Arg(0))
	}
	webOn := cfg.WebEnabled() && !*noWeb
	if err := api.CheckListen(cfg.API.Listen, cfg.API.Token); err != nil {
		return err
	}
	st := openStore(cfg, true)
	defer st.Close()
	// Chiave delle credenziali per le scansioni avviate dai client: il file
	// di chiave o NETDESK_PASSPHRASE; mai un prompt (il server gira da solo).
	var key *creds.Key
	switch {
	case cfg.Credentials.KeyFile != "":
		key = &creds.Key{KeyFile: cfg.Credentials.KeyFile}
	case os.Getenv("NETDESK_PASSPHRASE") != "":
		key = &creds.Key{Passphrase: os.Getenv("NETDESK_PASSPHRASE")}
	}
	if key != nil {
		if _, err := creds.Load(cfg.Credentials.File, *key); err != nil {
			return fmt.Errorf("credenziali: %w", err)
		}
	}
	if cfg.API.Write {
		if key == nil {
			log.Printf("scansioni dai client senza credenziali: imposta credentials.key_file per quelle che ne usano")
		}
	}
	srv := &http.Server{
		Addr:              cfg.API.Listen,
		Handler:           api.NewWithOptions(st, api.Options{Token: cfg.API.Token, Web: webOn, Write: cfg.API.Write, Config: cfg, CredKey: key}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	scheme := "http"
	if cfg.API.TLSCert != "" {
		scheme = "https"
	}
	log.Printf("%s in ascolto su %s (database %s)", version.Banner(), cfg.API.Listen, st.D.Name())
	if webOn {
		log.Printf("interfaccia web: %s://%s/", scheme, cfg.API.Listen)
	} else {
		log.Printf("interfaccia web disattivata; REST API: %s://%s/api/v1/", scheme, cfg.API.Listen)
	}
	var err error
	if cfg.API.TLSCert != "" {
		err = srv.ListenAndServeTLS(cfg.API.TLSCert, cfg.API.TLSKey)
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
