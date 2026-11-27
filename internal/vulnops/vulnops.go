// Package vulnops collega il database delle vulnerabilità alla
// configurazione e allo store: aggiornamento, controllo, stato. È usato da
// CLI, API e GUI locale.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package vulnops

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"netdesk/internal/config"
	"netdesk/internal/store"
	"netdesk/internal/vuln"
)

// ErrNoDB indica che il database locale non contiene gli ecosistemi necessari.
var ErrNoDB = errors.New("database delle vulnerabilità vuoto: eseguire \"netdesk vulns update\"")

// Ecosystems restituisce le distribuzioni da scaricare: quelle degli asset
// con inventario dei pacchetti più quelle indicate in configurazione.
func Ecosystems(ctx context.Context, st *store.Store, cfg config.Vulns) ([]vuln.Eco, error) {
	keys, err := st.PackageEcosystems(ctx)
	if err != nil {
		return nil, err
	}
	keys = append(keys, cfg.Ecosystems...)
	seen := map[string]bool{}
	var out []vuln.Eco
	for _, k := range keys {
		if seen[k] {
			continue
		}
		seen[k] = true
		if e, ok := vuln.EcoByKey(k); ok {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// Update scarica o importa gli archivi OSV. from (facoltativo) sostituisce il
// mirror della configurazione, ad esempio per un'importazione da chiavetta.
func Update(ctx context.Context, st *store.Store, cfg config.Vulns, from string, progress func(string, ...any)) (*vuln.Index, []vuln.Eco, error) {
	ecos, err := Ecosystems(ctx, st, cfg)
	if err != nil {
		return nil, nil, err
	}
	if len(ecos) == 0 {
		return nil, nil, errors.New("nessuna distribuzione da scaricare: raccogliere prima i pacchetti con una sorgente ssh o indicare vulns.ecosystems")
	}
	mirror := cfg.Mirror
	if from != "" {
		mirror = from
	}
	idx, err := vuln.Update(ctx, cfg.Dir, ecos, vuln.UpdateOptions{Mirror: mirror, Progress: progress})
	return idx, ecos, err
}

// Check confronta i pacchetti con il database locale e riconcilia.
func Check(ctx context.Context, st *store.Store, cfg *config.Config, actor string) (*store.VulnCheckStats, *store.ReconcileStats, error) {
	idx, err := vuln.Load(cfg.Vulns.Dir)
	if err != nil {
		return nil, nil, err
	}
	if len(idx.Ecosystems) == 0 {
		return nil, nil, ErrNoDB
	}
	cs, err := st.CheckVulns(ctx, idx, actor)
	if err != nil {
		return nil, nil, err
	}
	rs, err := st.Reconcile(ctx, cfg.Reconcile.StaleDays)
	return cs, rs, err
}

// DBInfo descrive un ecosistema del database locale.
type DBInfo struct {
	Ecosystem string    `json:"ecosystem"`
	Updated   time.Time `json:"updated"`
	Newest    time.Time `json:"newest"`    // voce più recente
	Abandoned bool      `json:"abandoned"` // nessuna voce nuova da 60 giorni
	Entries   int       `json:"entries"`
	Packages  int       `json:"packages"`
	Source    string    `json:"source"`
}

// Status è lo stato del controllo delle vulnerabilità.
type Status struct {
	Dir      string               `json:"dir"`
	DB       []DBInfo             `json:"db"`
	Needed   []string             `json:"needed"`  // distribuzioni degli asset
	Missing  []string             `json:"missing"` // di cui assenti dal database
	Checks   []store.VulnCheckRow `json:"checks"`
	Policy   store.VulnPolicy     `json:"policy"`
	Stale    bool                 `json:"stale"` // database più vecchio di 7 giorni o archivio abbandonato
	AutoScan bool                 `json:"auto_check"`
}

// GetStatus legge database locale e storico dei controlli.
func GetStatus(ctx context.Context, st *store.Store, cfg *config.Config) (*Status, error) {
	out := &Status{Dir: cfg.Vulns.Dir, DB: []DBInfo{}, Needed: []string{}, Missing: []string{}, Policy: st.Vulns, AutoScan: cfg.Vulns.AutoCheck()}
	meta, err := vuln.LoadMeta(cfg.Vulns.Dir)
	if err != nil {
		return nil, err
	}
	for k, e := range meta {
		out.DB = append(out.DB, DBInfo{Ecosystem: k, Updated: e.Updated, Newest: e.Newest, Abandoned: e.Stale(),
			Entries: e.Entries, Packages: e.Packages, Source: e.Source})
		if time.Since(e.Updated) > 7*24*time.Hour || e.Stale() {
			out.Stale = true
		}
	}
	sort.Slice(out.DB, func(i, j int) bool { return out.DB[i].Ecosystem < out.DB[j].Ecosystem })
	needed, err := st.PackageEcosystems(ctx)
	if err != nil {
		return nil, err
	}
	for _, k := range needed {
		out.Needed = append(out.Needed, k)
		if _, ok := meta[k]; !ok {
			out.Missing = append(out.Missing, k)
		}
	}
	if out.Checks, err = st.ListVulnChecks(ctx, 20); err != nil {
		return nil, err
	}
	return out, nil
}

// SelfResult è il controllo degli eseguibili di NetDesk.
type SelfResult struct {
	CheckedAt time.Time          `json:"checked_at"`
	Reports   []*vuln.SelfReport `json:"reports"`
	Errors    []string           `json:"errors,omitempty"`
}

var (
	selfMu    sync.Mutex
	selfCache *SelfResult
)

// Self controlla gli eseguibili di NetDesk con il database di Go. Il
// risultato resta valido un'ora (fresh = true lo ricalcola).
func Self(ctx context.Context, goDB string, fresh bool) (*SelfResult, error) {
	selfMu.Lock()
	defer selfMu.Unlock()
	if !fresh && selfCache != nil && time.Since(selfCache.CheckedAt) < time.Hour {
		return selfCache, nil
	}
	bins := vuln.Executables()
	if len(bins) == 0 {
		return nil, errors.New("eseguibile di NetDesk non trovato")
	}
	res := &SelfResult{CheckedAt: time.Now().UTC()}
	for _, b := range bins {
		r, err := vuln.CheckSelf(ctx, b, goDB)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", b, err))
			continue
		}
		res.Reports = append(res.Reports, r)
	}
	if len(res.Reports) == 0 {
		return nil, errors.New(res.Errors[0])
	}
	selfCache = res
	return res, nil
}
