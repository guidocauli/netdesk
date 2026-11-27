// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"netdesk/internal/collector"
	"netdesk/internal/model"
	"netdesk/internal/vuln"
)

// RuleVulnerable segnala un pacchetto con vulnerabilità note: un finding per
// asset e pacchetto, con soggetto vuln:<asset>,<pacchetto>.
const RuleVulnerable = "vulnerable_package"

// ActVulnCheck è il confronto dei pacchetti con il database delle vulnerabilità.
const ActVulnCheck = "vulns.check"

// SeverityCritical è la gravità delle vulnerabilità critiche.
const SeverityCritical = "critical"

// VulnPolicy decide quali vulnerabilità diventano incongruenze.
type VulnPolicy struct {
	// MinSeverity: gravità minima (critical, high, medium, low, unknown);
	// vuoto = low. Le trascurabili (negligible) restano solo in elenco.
	MinSeverity string `yaml:"min_severity,omitempty" json:"min_severity,omitempty"`
	// IncludeUnfixed: segnala anche le vulnerabilità senza una correzione
	// della distribuzione (di solito non c'è nulla da installare).
	IncludeUnfixed bool `yaml:"include_unfixed,omitempty" json:"include_unfixed,omitempty"`
}

func (p VulnPolicy) min() int {
	if p.MinSeverity == "" {
		return vuln.SeverityRank(vuln.SevLow)
	}
	return vuln.SeverityRank(p.MinSeverity)
}

// Validate controlla la soglia.
func (p VulnPolicy) Validate() error {
	if p.MinSeverity != "" && (!vuln.ValidSeverity(p.MinSeverity) || p.MinSeverity == vuln.SevNegligible) {
		return fmt.Errorf("vulns.min_severity non valido %q (critical, high, medium, low, unknown)", p.MinSeverity)
	}
	return nil
}

// Reportable dice se una corrispondenza diventa un'incongruenza.
func (p VulnPolicy) Reportable(severity, fixed string) bool {
	if fixed == "" && !p.IncludeUnfixed {
		return false
	}
	return severity != vuln.SevNegligible && vuln.SeverityRank(severity) >= p.min()
}

// findingSeverity traduce la gravità della vulnerabilità in quella del finding.
func findingSeverity(sev string) string {
	switch sev {
	case vuln.SevCritical:
		return SeverityCritical
	case vuln.SevHigh:
		return SeverityWarning
	}
	return SeverityInfo
}

func vulnSubject(assetID, pkg string) string { return "vuln:" + assetID + "," + pkg }

// VulnSubjectAsset ricava l'asset dal soggetto di un finding di vulnerabilità.
func VulnSubjectAsset(subject string) (assetID, pkg string, ok bool) {
	rest, ok := strings.CutPrefix(subject, "vuln:")
	if !ok {
		return "", "", false
	}
	return strings.Cut(rest, ",")
}

// ---------- Inventario dei pacchetti ----------

type pkgKey struct{ name, arch, version string }

// syncPackages sostituisce l'inventario dei pacchetti dell'asset. Dal secondo
// inventario in poi aggiornamenti, installazioni e rimozioni vanno nello
// storico (entity "package"): è l'evidenza delle patch applicate.
func (s *Store) syncPackages(ctx context.Context, tx *sql.Tx, sc *model.Scan, assetID string, fa collector.FoundAsset, now time.Time, st *IngestStats) error {
	var seen any
	if err := tx.QueryRowContext(ctx, s.q(`SELECT pkg_seen FROM asset WHERE id = ?`), assetID).Scan(&seen); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, s.q(`SELECT id, name, arch, version, COALESCE(source, ''), COALESCE(source_version, '') FROM package WHERE asset_id = ?`), assetID)
	if err != nil {
		return err
	}
	type oldPkg struct {
		id          int64
		src, srcVer string
	}
	old := map[pkgKey]oldPkg{}
	oldByName := map[string][]string{} // nome|arch -> versioni
	for rows.Next() {
		var k pkgKey
		var o oldPkg
		if err := rows.Scan(&o.id, &k.name, &k.arch, &k.version, &o.src, &o.srcVer); err != nil {
			rows.Close()
			return err
		}
		old[k] = o
		oldByName[k.name+"|"+k.arch] = append(oldByName[k.name+"|"+k.arch], k.version)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	want := map[pkgKey]collector.FoundPackage{}
	newByName := map[string][]string{}
	for _, p := range fa.Packages {
		if p.Name == "" || p.Version == "" {
			continue
		}
		k := pkgKey{p.Name, p.Arch, p.Version}
		if _, dup := want[k]; dup {
			continue
		}
		want[k] = p
		newByName[p.Name+"|"+p.Arch] = append(newByName[p.Name+"|"+p.Arch], p.Version)
	}
	for k, o := range old {
		if _, ok := want[k]; !ok {
			if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM package WHERE id = ?`), o.id); err != nil {
				return err
			}
		}
	}
	for k, p := range want {
		o, ok := old[k]
		switch {
		case !ok:
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO package (asset_id, name, arch, version, source, source_version) VALUES (?,?,?,?,?,?)`),
				assetID, k.name, k.arch, k.version, nullStr(p.Source), nullStr(p.SourceVersion)); err != nil {
				return err
			}
		case o.src != p.Source || o.srcVer != p.SourceVersion:
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE package SET source = ?, source_version = ? WHERE id = ?`),
				nullStr(p.Source), nullStr(p.SourceVersion), o.id); err != nil {
				return err
			}
		}
	}
	st.Packages += len(want)
	if seen != nil {
		// Storico: un nome|arch con versioni diverse è un aggiornamento.
		names := map[string]bool{}
		for n := range oldByName {
			names[n] = true
		}
		for n := range newByName {
			names[n] = true
		}
		keys := make([]string, 0, len(names))
		for n := range names {
			keys = append(keys, n)
		}
		sort.Strings(keys)
		for _, n := range keys {
			ov, nv := strings.Join(sortedCopy(oldByName[n]), ", "), strings.Join(sortedCopy(newByName[n]), ", ")
			if ov == nv {
				continue
			}
			name, arch, _ := strings.Cut(n, "|")
			field := "package:" + name
			if arch != "" && arch != "all" && arch != "noarch" {
				field += ":" + arch
			}
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO change_log (scan_id, entity, entity_id, field, old_value, new_value, changed_at)
				VALUES (?,?,?,?,?,?,?)`), sc.ID, "package", assetID, field, nullStr(ov), nullStr(nv), s.D.TimeArg(now)); err != nil {
				return err
			}
			st.PackagesChanged++
		}
	}
	_, err = tx.ExecContext(ctx, s.q(`UPDATE asset SET pkg_ecosystem = ?, pkg_ref = ?, pkg_seen = ? WHERE id = ?`),
		nullStr(fa.Ecosystem), fa.Ref, s.D.TimeArg(now), assetID)
	return err
}

func sortedCopy(l []string) []string {
	c := append([]string(nil), l...)
	sort.Strings(c)
	return c
}

// PackageRow è un pacchetto installato.
type PackageRow struct {
	Name          string `json:"name"`
	Arch          string `json:"arch"`
	Version       string `json:"version"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// PackageList è l'inventario dei pacchetti di un asset.
type PackageList struct {
	AssetID   string       `json:"asset_id"`
	Ecosystem string       `json:"ecosystem,omitempty"`
	Ref       string       `json:"ref,omitempty"`
	Seen      *time.Time   `json:"seen,omitempty"`
	Packages  []PackageRow `json:"packages"`
	Changes   []ChangeRow  `json:"changes,omitempty"` // ultime 200 variazioni
}

// ListPackages restituisce i pacchetti di un asset e le ultime variazioni.
func (s *Store) ListPackages(ctx context.Context, assetID string) (*PackageList, error) {
	if _, err := uuid.Parse(assetID); err != nil {
		return nil, ErrNotFound
	}
	out := &PackageList{AssetID: assetID, Packages: []PackageRow{}}
	var eco, ref sql.NullString
	var seen any
	err := s.DB.QueryRowContext(ctx, s.q(`SELECT pkg_ecosystem, pkg_ref, pkg_seen FROM asset WHERE id = ?`), assetID).Scan(&eco, &ref, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	out.Ecosystem, out.Ref = eco.String, ref.String
	if seen != nil {
		t, err := ScanTime(seen)
		if err != nil {
			return nil, err
		}
		out.Seen = &t
	}
	rows, err := s.DB.QueryContext(ctx, s.q(`SELECT name, arch, version, COALESCE(source, ''), COALESCE(source_version, '') FROM package
		WHERE asset_id = ? ORDER BY name, arch, version`), assetID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var p PackageRow
		if err := rows.Scan(&p.Name, &p.Arch, &p.Version, &p.Source, &p.SourceVersion); err != nil {
			rows.Close()
			return nil, err
		}
		out.Packages = append(out.Packages, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT field, COALESCE(old_value, ''), COALESCE(new_value, ''), changed_at FROM change_log
		WHERE entity = 'package' AND entity_id = ? ORDER BY changed_at DESC, id DESC LIMIT 200`), assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c ChangeRow
		var at any
		if err := rows.Scan(&c.Field, &c.Old, &c.New, &at); err != nil {
			return nil, err
		}
		c.At, _ = ScanTime(at)
		out.Changes = append(out.Changes, c)
	}
	return out, rows.Err()
}

// ---------- Confronto con il database ----------

// VulnCheckStats riassume un controllo.
type VulnCheckStats struct {
	CheckedAt  time.Time      `json:"checked_at"`
	Assets     int            `json:"assets"`   // asset confrontati
	Packages   int            `json:"packages"` // pacchetti confrontati
	Matches    int            `json:"matches"`  // vulnerabilità trovate (tutte)
	Fixable    int            `json:"fixable"`  // di cui con una correzione disponibile
	BySeverity map[string]int `json:"by_severity"`
	// Ecosistemi presenti sugli asset ma assenti dal database locale.
	MissingDB  []string          `json:"missing_db,omitempty"`
	Ecosystems map[string]string `json:"ecosystems,omitempty"` // ecosistema -> data del database
}

type checkAsset struct {
	id  string
	eco vuln.Eco
}

// CheckVulns confronta i pacchetti di tutti gli asset attivi con l'indice e
// sostituisce le corrispondenze. Per Debian e Ubuntu conta il pacchetto
// sorgente, per le distribuzioni rpm il pacchetto binario.
func (s *Store) CheckVulns(ctx context.Context, idx *vuln.Index, actor string) (*VulnCheckStats, error) {
	if idx == nil {
		return nil, invalid("database delle vulnerabilità non caricato")
	}
	now := time.Now().UTC()
	st := &VulnCheckStats{CheckedAt: now, BySeverity: map[string]int{}, Ecosystems: map[string]string{}}
	err := s.manage(ctx, actor, ActVulnCheck, "vulns", nil, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, pkg_ecosystem FROM asset WHERE pkg_ecosystem IS NOT NULL AND status <> ?`), model.StatusRetired)
		if err != nil {
			return err
		}
		var assets []checkAsset
		missing := map[string]bool{}
		for rows.Next() {
			var a checkAsset
			var key string
			if err := rows.Scan(&a.id, &key); err != nil {
				rows.Close()
				return err
			}
			e, ok := vuln.EcoByKey(key)
			if !ok {
				continue
			}
			if idx.Ecosystems[key] == nil {
				missing[key] = true
				continue
			}
			a.eco = e
			assets = append(assets, a)
			st.Ecosystems[key] = idx.Ecosystems[key].Updated.Format("2006-01-02")
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for k := range missing {
			st.MissingDB = append(st.MissingDB, k)
		}
		sort.Strings(st.MissingDB)

		// La prima rilevazione di ogni vulnerabilità si conserva tra un controllo e l'altro.
		first := map[string]any{}
		rows, err = tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "asset_id")+`, package, vuln_id, first_seen FROM vuln_match`))
		if err != nil {
			return err
		}
		for rows.Next() {
			var a, p, v string
			var fs any
			if err := rows.Scan(&a, &p, &v, &fs); err != nil {
				rows.Close()
				return err
			}
			t, err := ScanTime(fs)
			if err != nil {
				rows.Close()
				return err
			}
			first[a+"|"+p+"|"+v] = s.D.TimeArg(t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// Le corrispondenze degli asset ritirati o senza più inventario spariscono.
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM vuln_match WHERE asset_id IN (SELECT id FROM asset WHERE status = ? OR pkg_ecosystem IS NULL)`),
			model.StatusRetired); err != nil {
			return err
		}
		ins := newBatch(s, tx, `INSERT INTO vuln_match (asset_id, package, version, vuln_id, cves, severity, score, fixed, summary, note, ref_url, first_seen) VALUES `, 12)
		for _, a := range assets {
			if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM vuln_match WHERE asset_id = ?`), a.id); err != nil {
				return err
			}
			prows, err := tx.QueryContext(ctx, s.q(`SELECT name, version, COALESCE(source, ''), COALESCE(source_version, '') FROM package WHERE asset_id = ?`), a.id)
			if err != nil {
				return err
			}
			type pv struct{ name, ver string }
			var pkgs []pv
			seen := map[pv]bool{}
			for prows.Next() {
				var n, v, sn, sv string
				if err := prows.Scan(&n, &v, &sn, &sv); err != nil {
					prows.Close()
					return err
				}
				p := pv{n, v}
				if a.eco.SourceNames && sn != "" {
					p = pv{sn, sv}
					if sv == "" {
						p.ver = v
					}
				}
				if !seen[p] {
					seen[p] = true
					pkgs = append(pkgs, p)
				}
			}
			prows.Close()
			if err := prows.Err(); err != nil {
				return err
			}
			st.Assets++
			st.Packages += len(pkgs)
			for _, p := range pkgs {
				for _, m := range idx.Lookup(a.eco, p.name, p.ver) {
					fs, ok := first[a.id+"|"+p.name+"|"+m.ID]
					if !ok {
						fs = s.D.TimeArg(now)
					}
					var score any
					if m.Score > 0 {
						score = m.Score
					}
					if err := ins.add(ctx, a.id, p.name, p.ver, m.ID, nullStr(strings.Join(m.CVEs, " ")), m.Severity, score,
						nullStr(m.Fixed), nullStr(m.Summary), nullStr(m.Note), nullStr(m.URL), fs); err != nil {
						return err
					}
					st.Matches++
					st.BySeverity[m.Severity]++
					if m.Fixed != "" {
						st.Fixable++
					}
				}
			}
		}
		if err := ins.flush(ctx); err != nil {
			return err
		}
		detail, _ := json.Marshal(st)
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO vuln_check (checked_at, actor, assets, packages, matches, detail) VALUES (?,?,?,?,?,?)`),
			s.D.TimeArg(now), actorOrUnknown(actor), st.Assets, st.Packages, st.Matches, string(detail))
		return err
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

func actorOrUnknown(a string) string {
	if a, _ = cleanText("attore", a, maxActorLen, false); a == "" {
		return "sconosciuto"
	}
	return a
}

// batch raggruppa gli INSERT in istruzioni da più righe.
type batch struct {
	s      *Store
	tx     *sql.Tx
	prefix string
	cols   int
	rows   int
	args   []any
}

const batchRows = 200

func newBatch(s *Store, tx *sql.Tx, prefix string, cols int) *batch {
	return &batch{s: s, tx: tx, prefix: prefix, cols: cols}
}

func (b *batch) add(ctx context.Context, args ...any) error {
	if len(args) != b.cols {
		return fmt.Errorf("batch: %d valori invece di %d", len(args), b.cols)
	}
	b.args = append(b.args, args...)
	b.rows++
	if b.rows >= batchRows {
		return b.flush(ctx)
	}
	return nil
}

func (b *batch) flush(ctx context.Context) error {
	if b.rows == 0 {
		return nil
	}
	one := "(" + strings.TrimSuffix(strings.Repeat("?,", b.cols), ",") + ")"
	q := b.prefix + strings.TrimSuffix(strings.Repeat(one+",", b.rows), ",")
	_, err := b.tx.ExecContext(ctx, b.s.q(q), b.args...)
	b.rows, b.args = 0, b.args[:0]
	return err
}

// ---------- Elenchi ----------

// VulnRow è una vulnerabilità trovata su un asset.
type VulnRow struct {
	AssetID   string    `json:"asset_id"`
	AssetName string    `json:"asset_name"`
	Ecosystem string    `json:"ecosystem"`
	Package   string    `json:"package"`
	Version   string    `json:"version"`
	ID        string    `json:"id"`
	CVEs      []string  `json:"cves,omitempty"`
	Severity  string    `json:"severity"`
	Score     float64   `json:"score,omitempty"`
	Fixed     string    `json:"fixed,omitempty"`
	Summary   string    `json:"summary,omitempty"`
	Note      string    `json:"note,omitempty"`
	URL       string    `json:"url,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	Reported  bool      `json:"reported"` // supera la soglia e diventa un'incongruenza
}

// VulnFilter seleziona le vulnerabilità.
type VulnFilter struct {
	AssetID     string `json:"asset_id,omitempty"`
	MinSeverity string `json:"min_severity,omitempty"`
	FixableOnly bool   `json:"fixable,omitempty"`
	Query       string `json:"q,omitempty"` // pacchetto, CVE o identificativo
	Limit       int    `json:"limit,omitempty"`
}

// ListVulns elenca le vulnerabilità trovate, dalla più grave.
func (s *Store) ListVulns(ctx context.Context, f VulnFilter) ([]VulnRow, error) {
	if f.MinSeverity != "" && !vuln.ValidSeverity(f.MinSeverity) {
		return nil, invalid("gravità non valida %q", f.MinSeverity)
	}
	q := `SELECT ` + textCol(s.D, "v.asset_id") + `, a.display_name, COALESCE(a.pkg_ecosystem, ''), v.package, v.version, v.vuln_id,
		COALESCE(v.cves, ''), v.severity, COALESCE(v.score, 0), COALESCE(v.fixed, ''), COALESCE(v.summary, ''), COALESCE(v.note, ''),
		COALESCE(v.ref_url, ''), v.first_seen FROM vuln_match v JOIN asset a ON a.id = v.asset_id WHERE a.status <> ?`
	args := []any{model.StatusRetired}
	if f.AssetID != "" {
		if _, err := uuid.Parse(f.AssetID); err != nil {
			return []VulnRow{}, nil
		}
		q += ` AND v.asset_id = ?`
		args = append(args, f.AssetID)
	}
	if f.FixableOnly {
		q += ` AND v.fixed IS NOT NULL`
	}
	rows, err := s.DB.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pol := s.Vulns
	min := -1
	if f.MinSeverity != "" {
		min = vuln.SeverityRank(f.MinSeverity)
	}
	qy := strings.ToLower(strings.TrimSpace(f.Query))
	out := []VulnRow{}
	for rows.Next() {
		var r VulnRow
		var cves string
		var fs any
		if err := rows.Scan(&r.AssetID, &r.AssetName, &r.Ecosystem, &r.Package, &r.Version, &r.ID, &cves, &r.Severity, &r.Score,
			&r.Fixed, &r.Summary, &r.Note, &r.URL, &fs); err != nil {
			return nil, err
		}
		if r.FirstSeen, err = ScanTime(fs); err != nil {
			return nil, err
		}
		r.CVEs = strings.Fields(cves)
		if vuln.SeverityRank(r.Severity) < min {
			continue
		}
		if qy != "" && !strings.Contains(strings.ToLower(r.Package), qy) && !strings.Contains(strings.ToLower(r.ID), qy) &&
			!strings.Contains(strings.ToLower(cves), qy) && !strings.Contains(strings.ToLower(r.AssetName), qy) {
			continue
		}
		r.Reported = pol.Reportable(r.Severity, r.Fixed)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := vuln.SeverityRank(a.Severity), vuln.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if (a.Fixed != "") != (b.Fixed != "") {
			return a.Fixed != ""
		}
		if a.AssetName != b.AssetName {
			return a.AssetName < b.AssetName
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ID < b.ID
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// VulnCheckRow è un controllo eseguito.
type VulnCheckRow struct {
	CheckedAt time.Time       `json:"checked_at"`
	Actor     string          `json:"actor"`
	Assets    int             `json:"assets"`
	Packages  int             `json:"packages"`
	Matches   int             `json:"matches"`
	Detail    json.RawMessage `json:"detail,omitempty"`
}

// ListVulnChecks restituisce gli ultimi controlli (evidenza per ISO 27001, 8.8).
func (s *Store) ListVulnChecks(ctx context.Context, limit int) ([]VulnCheckRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 20
	}
	rows, err := s.DB.QueryContext(ctx, fmt.Sprintf(`SELECT checked_at, actor, assets, packages, matches, `+textCol(s.D, "detail")+`
		FROM vuln_check ORDER BY checked_at DESC, id DESC LIMIT %d`, limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VulnCheckRow{}
	for rows.Next() {
		var r VulnCheckRow
		var at any
		var d sql.NullString
		if err := rows.Scan(&at, &r.Actor, &r.Assets, &r.Packages, &r.Matches, &d); err != nil {
			return nil, err
		}
		if r.CheckedAt, err = ScanTime(at); err != nil {
			return nil, err
		}
		if d.Valid {
			r.Detail = json.RawMessage(d.String)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------- Riconciliazione ----------

type vulnAgg struct {
	asset, name, pkg, version, eco, fixed string
	ids, cves                             []string
	sev                                   string
	score                                 float64
}

// vulnFindings calcola i finding di vulnerabilità desiderati: uno per asset e
// pacchetto, con le vulnerabilità che superano la soglia.
func (s *Store) vulnFindings(ctx context.Context, tx execer, add func(rule, subject, sev string, detail map[string]any)) error {
	rows, err := s.queryRows(ctx, tx, s.q(`SELECT `+textCol(s.D, "v.asset_id")+`, a.display_name, COALESCE(a.pkg_ecosystem, ''), v.package, v.version,
		v.vuln_id, COALESCE(v.cves, ''), v.severity, COALESCE(v.score, 0), COALESCE(v.fixed, '') FROM vuln_match v JOIN asset a ON a.id = v.asset_id
		WHERE a.status <> ?`), model.StatusRetired)
	if err != nil {
		return err
	}
	defer rows.Close()
	pol := s.Vulns
	aggs := map[string]*vulnAgg{}
	var order []string
	for rows.Next() {
		var assetID, name, eco, pkg, ver, id, cves, sev, fixed string
		var score float64
		if err := rows.Scan(&assetID, &name, &eco, &pkg, &ver, &id, &cves, &sev, &score, &fixed); err != nil {
			return err
		}
		if !pol.Reportable(sev, fixed) {
			continue
		}
		key := vulnSubject(assetID, pkg)
		g := aggs[key]
		if g == nil {
			g = &vulnAgg{asset: assetID, name: name, pkg: pkg, version: ver, eco: eco, sev: sev}
			aggs[key] = g
			order = append(order, key)
		}
		g.ids = append(g.ids, id)
		for _, c := range strings.Fields(cves) {
			if !containsStr(g.cves, c) {
				g.cves = append(g.cves, c)
			}
		}
		if vuln.SeverityRank(sev) > vuln.SeverityRank(g.sev) {
			g.sev = sev
		}
		if score > g.score {
			g.score = score
		}
		// La versione da installare è la più alta tra le correzioni.
		if fixed != "" {
			e, ok := vuln.EcoByKey(eco)
			if g.fixed == "" || (ok && e.Compare(fixed, g.fixed) > 0) {
				g.fixed = fixed
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, key := range order {
		g := aggs[key]
		sort.Strings(g.ids)
		sort.Strings(g.cves)
		d := map[string]any{"asset": g.name, "package": g.pkg, "version": g.version, "ecosystem": g.eco,
			"severity": g.sev, "advisories": g.ids, "count": len(g.ids)}
		if len(g.cves) > 0 {
			d["cves"] = g.cves
		}
		if g.fixed != "" {
			d["fixed"] = g.fixed
		}
		if g.score > 0 {
			d["score"] = g.score
		}
		add(RuleVulnerable, key, findingSeverity(g.sev), d)
	}
	return nil
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// reopenAccepted revoca l'accettazione di un finding di vulnerabilità quando
// compaiono vulnerabilità nuove sullo stesso pacchetto: il rischio accettato
// non è più lo stesso.
func (s *Store) reopenAccepted(ctx context.Context, tx *sql.Tx, want map[string]wanted, open map[string]string, now time.Time) (int, error) {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, subject_ref, `+textCol(s.D, "detail")+` FROM finding
		WHERE rule = ? AND closed_at IS NULL AND ack_at IS NOT NULL`), RuleVulnerable)
	if err != nil {
		return 0, err
	}
	type acc struct{ id, subject, detail string }
	var list []acc
	for rows.Next() {
		var a acc
		var d sql.NullString
		if err := rows.Scan(&a.id, &a.subject, &d); err != nil {
			rows.Close()
			return 0, err
		}
		a.detail = d.String
		list = append(list, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, a := range list {
		w, ok := want[RuleVulnerable+"|"+a.subject]
		if !ok || open[RuleVulnerable+"|"+a.subject] != a.id {
			continue
		}
		var old struct {
			Advisories []string `json:"advisories"`
		}
		json.Unmarshal([]byte(a.detail), &old)
		var added []string
		for _, id := range w.detail["advisories"].([]string) {
			if !containsStr(old.Advisories, id) {
				added = append(added, id)
			}
		}
		if len(added) == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE finding SET ack_at = NULL, ack_by = NULL, ack_note = NULL, ack_until = NULL WHERE id = ?`), a.id); err != nil {
			return 0, err
		}
		if err := s.logAction(ctx, tx, "riconciliazione", ActFindingUnack, "finding:"+a.id,
			map[string]any{"reason": "nuove vulnerabilità", "advisories": added}, "ok"); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

// ---------- Unione, separazione, ritiro ----------

// closeVulnFindings chiude i finding di vulnerabilità di un asset.
func (s *Store) closeVulnFindings(ctx context.Context, ex execer, assetID string, now time.Time) error {
	_, err := ex.ExecContext(ctx, s.q(`UPDATE finding SET closed_at = ? WHERE closed_at IS NULL AND rule = ? AND subject_ref LIKE ?`),
		s.D.TimeArg(now), RuleVulnerable, "vuln:"+assetID+",%")
	return err
}

// movePackages sposta inventario, vulnerabilità, storico dei pacchetti e
// finding di vulnerabilità (accettazioni comprese) da un asset a un altro.
func (s *Store) movePackages(ctx context.Context, tx *sql.Tx, from, to string) error {
	var eco, ref sql.NullString
	var seen any
	if err := tx.QueryRowContext(ctx, s.q(`SELECT pkg_ecosystem, pkg_ref, pkg_seen FROM asset WHERE id = ?`), from).Scan(&eco, &ref, &seen); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE package SET asset_id = ? WHERE asset_id = ?`,
		`UPDATE vuln_match SET asset_id = ? WHERE asset_id = ?`,
		`UPDATE change_log SET entity_id = ? WHERE entity = 'package' AND entity_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, s.q(q), to, from); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET pkg_ecosystem = ?, pkg_ref = ?, pkg_seen = ? WHERE id = ?`),
		nullStr(eco.String), nullStr(ref.String), seen, to); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET pkg_ecosystem = NULL, pkg_ref = NULL, pkg_seen = NULL WHERE id = ?`), from); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, subject_ref FROM finding WHERE rule = ? AND subject_ref LIKE ?`),
		RuleVulnerable, "vuln:"+from+",%")
	if err != nil {
		return err
	}
	type fr struct{ id, subj string }
	var list []fr
	for rows.Next() {
		var f fr
		if err := rows.Scan(&f.id, &f.subj); err != nil {
			rows.Close()
			return err
		}
		list = append(list, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range list {
		_, pkg, _ := VulnSubjectAsset(f.subj)
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE finding SET subject_ref = ? WHERE id = ?`), vulnSubject(to, pkg), f.id); err != nil {
			return err
		}
	}
	return nil
}

// mergePackages porta l'inventario di src su dst, se dst non ne ha uno suo;
// altrimenti quello di src si scarta (e i suoi finding si chiudono).
func (s *Store) mergePackages(ctx context.Context, tx *sql.Tx, src, dst string, now time.Time) error {
	var n int
	if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM package WHERE asset_id = ?`), dst).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		var srcHas any
		if err := tx.QueryRowContext(ctx, s.q(`SELECT pkg_seen FROM asset WHERE id = ?`), src).Scan(&srcHas); err != nil {
			return err
		}
		if srcHas != nil {
			return s.movePackages(ctx, tx, src, dst)
		}
	}
	for _, q := range []string{`DELETE FROM package WHERE asset_id = ?`, `DELETE FROM vuln_match WHERE asset_id = ?`} {
		if _, err := tx.ExecContext(ctx, s.q(q), src); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE change_log SET entity_id = ? WHERE entity = 'package' AND entity_id = ?`), dst, src); err != nil {
		return err
	}
	return s.closeVulnFindings(ctx, tx, src, now)
}

// splitPackages: se il riferimento separato è quello che ha fornito i
// pacchetti, l'inventario segue il nuovo asset.
func (s *Store) splitPackages(ctx context.Context, tx *sql.Tx, from, to, ref string) error {
	var pref sql.NullString
	if err := tx.QueryRowContext(ctx, s.q(`SELECT pkg_ref FROM asset WHERE id = ?`), from).Scan(&pref); err != nil {
		return err
	}
	if pref.String != ref {
		return nil
	}
	return s.movePackages(ctx, tx, from, to)
}

// countVulns conta per asset i pacchetti vulnerabili aperti e non accettati.
func (s *Store) countVulns(ctx context.Context, nowArg any, f func(id string, n, critical int)) error {
	rows, err := s.DB.QueryContext(ctx, s.q(`SELECT subject_ref, severity FROM finding WHERE `+openFindingSQL+` AND rule = ?`), nowArg, RuleVulnerable)
	if err != nil {
		return err
	}
	defer rows.Close()
	n, crit := map[string]int{}, map[string]int{}
	for rows.Next() {
		var subj, sev string
		if err := rows.Scan(&subj, &sev); err != nil {
			return err
		}
		if id, _, ok := VulnSubjectAsset(subj); ok {
			n[id]++
			if sev == SeverityCritical {
				crit[id]++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, c := range n {
		f(id, c, crit[id])
	}
	return nil
}

// PackageEcosystems elenca le distribuzioni degli asset con inventario.
func (s *Store) PackageEcosystems(ctx context.Context) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(`SELECT DISTINCT pkg_ecosystem FROM asset WHERE pkg_ecosystem IS NOT NULL AND status <> ?`), model.StatusRetired)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	sort.Strings(out)
	return out, rows.Err()
}
