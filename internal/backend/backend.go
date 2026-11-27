// Package backend dà alla GUI un accesso unico ai dati di NetDesk: diretto
// sul database (modalità locale) o tramite la REST API di netdesk serve
// (modalità remota).
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package backend

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/model"
	"netdesk/internal/ops"
	"netdesk/internal/store"
	"netdesk/internal/vulnops"
)

// Backend è l'insieme delle letture usate dall'interfaccia.
type Backend interface {
	// Describe dice in breve a cosa si è collegati (per la barra di stato).
	Describe() string
	Summary(ctx context.Context) (*store.Summary, error)
	ListScans(ctx context.Context, limit int) ([]store.ScanRow, error)
	ListAssets(ctx context.Context, f store.AssetFilter) ([]store.AssetRow, error)
	GetAsset(ctx context.Context, id string) (*store.AssetDetail, error)
	Map(ctx context.Context, vlan int, withVMs bool) (*store.MapGraph, error)
	ListIPs(ctx context.Context, f model.IPFilter) ([]store.IPRow, error)
	ListVLANs(ctx context.Context, vlan int) ([]store.VLANInfo, error)
	ListVNIs(ctx context.Context) ([]store.VNIInfo, error)
	ListFindings(ctx context.Context, f store.FindingFilter) ([]store.FindingRow, error)
	ListLinks(ctx context.Context, method string) ([]store.LinkRow, error)
	// ListVulns restituisce tutte le vulnerabilità trovate; Reported dice
	// quali superano la soglia della configurazione.
	ListVulns(ctx context.Context, f store.VulnFilter) ([]store.VulnRow, error)
	ListPackages(ctx context.Context, assetID string) (*store.PackageList, error)
	VulnStatus(ctx context.Context) (*vulnops.Status, error)
	// VulnSelf controlla gli eseguibili di NetDesk (in remoto quelli del server).
	VulnSelf(ctx context.Context, fresh bool) (*vulnops.SelfResult, error)
	Close() error

	Manager
	Operator
}

// Job è un'operazione lunga che scrive nel database.
type Job struct {
	Op      string            // scan, reconcile, prune, networks-sync, vulns-update, vulns-check
	Sources []string          // per scan: nomi delle sorgenti o "all"
	Adhoc   *collector.Source // per scan: sorgente puntuale, non salvata
	// Key apre l'archivio delle credenziali (solo in locale: in remoto si
	// usano quelle del server).
	Key creds.Key
}

// SourceInfo descrive le sorgenti disponibili.
type SourceInfo struct {
	Sources []collector.Source
	// CredsAvailable: in remoto, il server può aprire le sue credenziali.
	CredsAvailable bool
}

// Operator avvia le operazioni lunghe (raccolta, riconciliazione, ...).
type Operator interface {
	// ConfigPath è la configurazione locale; vuoto in remoto (sorgenti e
	// credenziali si gestiscono sul server).
	ConfigPath() string
	Sources(ctx context.Context) (*SourceInfo, error)
	// Run esegue l'operazione e ne riporta l'avanzamento con log (chiamato
	// da un'altra goroutine). Interrompere ctx la ferma.
	Run(ctx context.Context, j Job, log ops.Logf) error
}

// Manager raccoglie le funzioni di gestione. L'autore delle azioni è
// l'utente del sistema (in locale) o quello dichiarato al server (in remoto).
type Manager interface {
	// CanWrite dice se la gestione è disponibile (in remoto dipende da api.write).
	CanWrite() bool
	EditAsset(ctx context.Context, id string, p store.AssetPatch) error
	ConfirmAsset(ctx context.Context, id, kind, name string) error
	Retire(ctx context.Context, id string) error
	Reactivate(ctx context.Context, id string) error
	Merge(ctx context.Context, src, into string) error
	Split(ctx context.Context, id, ref string) (string, error)
	Distinct(ctx context.Context, a, b string) error
	Accept(ctx context.Context, findingID, note string, until *time.Time) error
	Unaccept(ctx context.Context, findingID string) error
	Networks(ctx context.Context) ([]store.NetworkRow, error)
	CreateNetwork(ctx context.Context, in store.NetworkInput) (string, error)
	EditNetwork(ctx context.Context, id string, in store.NetworkInput) error
	RemoveNetwork(ctx context.Context, id string) error
	Actions(ctx context.Context, limit int, target string) ([]store.ActionRow, error)
	// CheckVulns confronta i pacchetti con il database locale (del server, in remoto).
	CheckVulns(ctx context.Context) (*store.VulnCheckStats, error)
}

// ErrReadOnly indica un server remoto senza api.write.
var ErrReadOnly = errors.New("il server è in sola lettura (api.write: false)")

// User è il nome dell'utente del sistema, per il registro delle azioni.
func User() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	for _, k := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "sconosciuto"
}

// ErrNotFound è restituito da GetAsset per un asset inesistente, in entrambe le modalità.
var ErrNotFound = store.ErrNotFound

// Local legge direttamente il database indicato nella configurazione.
type Local struct {
	*store.Store
	cfg     *config.Config
	cfgPath string
	desc    string
	actor   string
}

// OpenLocal apre il database della configurazione in path (vuoto = predefinita).
// Un database SQLite inesistente non viene creato: la GUI non deve
// lasciare file vuoti in giro quando si sbaglia percorso.
func OpenLocal(path string) (*Local, error) {
	if path == "" {
		path = config.Path()
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	dsn := cfg.Database.DSN
	if f, ok := sqliteFile(dsn); ok {
		if _, err := os.Stat(f); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("database %s inesistente: eseguire prima netdesk migrate o netdesk scan", f)
			}
			return nil, err
		}
	}
	st, err := store.Open(dsn)
	if err != nil {
		return nil, err
	}
	if err := st.Migrate(); err != nil {
		st.Close()
		return nil, err
	}
	if f, ok := sqliteFile(dsn); ok {
		for _, x := range []string{f, f + "-wal", f + "-shm"} {
			os.Chmod(x, 0o600)
		}
	}
	st.Correlation = cfg.Correlation
	st.Vulns = store.VulnPolicy{MinSeverity: cfg.Vulns.MinSeverity, IncludeUnfixed: cfg.Vulns.IncludeUnfixed}
	return &Local{Store: st, cfg: cfg, cfgPath: path, desc: "locale · " + st.D.Name() + " · " + describeDSN(dsn), actor: "gui:" + User()}, nil
}

// NewLocal avvolge uno store già aperto (usato dai test).
func NewLocal(st *store.Store, desc string) *Local {
	return &Local{Store: st, cfg: config.Default(), desc: desc, actor: "gui:" + User()}
}

// SetConfig sostituisce la configurazione (database delle vulnerabilità; test).
func (l *Local) SetConfig(c *config.Config) { l.cfg = c }

// VulnStatus implementa Backend.
func (l *Local) VulnStatus(ctx context.Context) (*vulnops.Status, error) {
	return vulnops.GetStatus(ctx, l.Store, l.cfg)
}

// VulnSelf implementa Backend: controlla la GUI e gli altri programmi accanto.
func (l *Local) VulnSelf(ctx context.Context, fresh bool) (*vulnops.SelfResult, error) {
	return vulnops.Self(ctx, l.cfg.Vulns.GoDB, fresh)
}

// CheckVulns implementa Manager.
func (l *Local) CheckVulns(ctx context.Context) (*store.VulnCheckStats, error) {
	cs, _, err := vulnops.Check(ctx, l.Store, l.cfg, l.actor)
	return cs, err
}

// CanWrite implementa Manager: in locale si scrive sempre.
func (l *Local) CanWrite() bool { return true }

// EditAsset implementa Manager.
func (l *Local) EditAsset(ctx context.Context, id string, p store.AssetPatch) error {
	return l.UpdateAsset(ctx, id, p, l.actor)
}

// ConfirmAsset implementa Manager.
func (l *Local) ConfirmAsset(ctx context.Context, id, kind, name string) error {
	return l.Store.ConfirmAsset(ctx, id, kind, name, l.actor)
}

// Retire implementa Manager.
func (l *Local) Retire(ctx context.Context, id string) error { return l.RetireAsset(ctx, id, l.actor) }

// Reactivate implementa Manager.
func (l *Local) Reactivate(ctx context.Context, id string) error {
	return l.ReactivateAsset(ctx, id, l.actor)
}

// Merge implementa Manager.
func (l *Local) Merge(ctx context.Context, src, into string) error {
	return l.MergeAssets(ctx, src, into, l.actor)
}

// Split implementa Manager.
func (l *Local) Split(ctx context.Context, id, ref string) (string, error) {
	return l.SplitRef(ctx, id, ref, l.actor)
}

// Distinct implementa Manager.
func (l *Local) Distinct(ctx context.Context, a, b string) error {
	return l.MarkDistinct(ctx, a, b, l.actor)
}

// Accept implementa Manager.
func (l *Local) Accept(ctx context.Context, id, note string, until *time.Time) error {
	return l.AckFinding(ctx, id, note, until, l.actor)
}

// Unaccept implementa Manager.
func (l *Local) Unaccept(ctx context.Context, id string) error {
	return l.UnackFinding(ctx, id, l.actor)
}

// Networks implementa Manager.
func (l *Local) Networks(ctx context.Context) ([]store.NetworkRow, error) { return l.ListNetworks(ctx) }

// CreateNetwork implementa Manager.
func (l *Local) CreateNetwork(ctx context.Context, in store.NetworkInput) (string, error) {
	return l.AddNetwork(ctx, in, l.actor)
}

// EditNetwork implementa Manager.
func (l *Local) EditNetwork(ctx context.Context, id string, in store.NetworkInput) error {
	return l.UpdateNetwork(ctx, id, in, l.actor)
}

// RemoveNetwork implementa Manager.
func (l *Local) RemoveNetwork(ctx context.Context, id string) error {
	return l.DeleteNetwork(ctx, id, l.actor)
}

// Actions implementa Manager.
func (l *Local) Actions(ctx context.Context, limit int, target string) ([]store.ActionRow, error) {
	return l.ListActions(ctx, limit, target)
}

// Describe implementa Backend.
func (l *Local) Describe() string { return l.desc }

func sqliteFile(dsn string) (string, bool) {
	if !strings.HasPrefix(dsn, "sqlite://") {
		return "", false
	}
	return strings.SplitN(strings.TrimPrefix(dsn, "sqlite://"), "?", 2)[0], true
}

// describeDSN mostra il database senza credenziali.
func describeDSN(dsn string) string {
	if f, ok := sqliteFile(dsn); ok {
		return filepath.Base(f)
	}
	s := dsn
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	if q := strings.IndexAny(s, "?"); q >= 0 {
		s = s[:q]
	}
	s = strings.TrimPrefix(s, "tcp(")
	s = strings.Replace(s, ")/", "/", 1)
	return s
}

// ConfigPath implementa Operator.
func (l *Local) ConfigPath() string { return l.cfgPath }

// config rilegge la configurazione: sorgenti e reti possono essere cambiate
// dalla GUI o a mano dopo la connessione. Il database resta quello aperto,
// e le impostazioni già in uso (correlazione, politica delle vulnerabilità)
// non cambiano fino alla prossima connessione: si leggono da altre
// goroutine, e cambiarle qui sarebbe una corsa.
func (l *Local) config() (*config.Config, error) {
	if l.cfgPath == "" {
		return l.cfg, nil
	}
	c, err := config.Load(l.cfgPath)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Sources implementa Operator.
func (l *Local) Sources(ctx context.Context) (*SourceInfo, error) {
	c, err := l.config()
	if err != nil {
		return nil, err
	}
	return &SourceInfo{Sources: c.Sources, CredsAvailable: true}, nil
}

// Run implementa Operator.
func (l *Local) Run(ctx context.Context, j Job, log ops.Logf) error {
	cfg, err := l.config()
	if err != nil {
		return err
	}
	switch j.Op {
	case "scan":
		var sources []collector.Source
		switch {
		case j.Adhoc != nil && len(j.Sources) > 0:
			return errors.New("indicare sorgenti oppure una scansione puntuale, non entrambe")
		case j.Adhoc != nil:
			if err := ops.ValidateSource(*j.Adhoc); err != nil {
				return err
			}
			sources = []collector.Source{*j.Adhoc}
		default:
			if sources, err = ops.Select(cfg, j.Sources...); err != nil {
				return err
			}
		}
		var vault *creds.Vault
		if ops.NeedsVault(sources) {
			if vault, err = creds.Load(cfg.Credentials.File, j.Key); err != nil {
				return fmt.Errorf("credenziali: %w", err)
			}
		}
		_, err = ops.Scan(ctx, cfg, l.Store, vault, sources, log)
		return err
	case "reconcile":
		_, err = ops.Reconcile(ctx, cfg, l.Store, log)
	case "prune":
		_, err = ops.Prune(ctx, cfg, l.Store, log, false)
	case "networks-sync":
		_, err = ops.SyncNetworks(ctx, cfg, l.Store, log)
	case "vulns-update":
		err = ops.UpdateVulnDB(ctx, cfg, l.Store, "", log)
	case "vulns-check":
		cs, rs, cerr := vulnops.Check(ctx, l.Store, cfg, l.actor)
		if cerr != nil {
			return cerr
		}
		log("%s", ops.DescribeCheck(cs))
		log("riconciliazione: %d finding aperti (%d nuovi, %d risolti)", rs.Open, rs.Opened, rs.Closed)
	default:
		return fmt.Errorf("operazione sconosciuta %q", j.Op)
	}
	return err
}
