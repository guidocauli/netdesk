// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package vuln

import (
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DefaultOSVMirror è l'archivio pubblico del database OSV, un file zip per
// ecosistema. Un mirror locale può avere la stessa struttura in una cartella:
// <mirror>/<ecosistema>/all.zip.
const DefaultOSVMirror = "https://osv-vulnerabilities.storage.googleapis.com"

// Formati di versione.
const (
	FormatDeb = "deb"
	FormatRPM = "rpm"
)

// Livelli di gravità normalizzati, dal più alto.
const (
	SevCritical   = "critical"
	SevHigh       = "high"
	SevMedium     = "medium"
	SevLow        = "low"
	SevNegligible = "negligible" // trascurabile per la distribuzione
	SevUnknown    = "unknown"
)

// Una gravità sconosciuta (non ancora valutata) sta tra media e bassa.
var sevRank = map[string]int{SevCritical: 6, SevHigh: 5, SevMedium: 4, SevUnknown: 3, SevLow: 2, SevNegligible: 1}

// SeverityRank ordina i livelli (più alto = più grave).
func SeverityRank(s string) int { return sevRank[s] }

// ValidSeverity dice se s è un livello conosciuto.
func ValidSeverity(s string) bool {
	_, ok := sevRank[s]
	return ok
}

// Eco descrive un ecosistema di pacchetti: una versione di una distribuzione.
type Eco struct {
	Key    string // es. Debian:12, Ubuntu:24.04:LTS, AlmaLinux:9, Red Hat:enterprise_linux:9
	Format string // deb o rpm
	// Archive è la cartella dell'archivio OSV che contiene l'ecosistema.
	// Si usano gli archivi generali della distribuzione: quelli per release
	// (es. Debian:12/all.zip) non vengono più aggiornati.
	Archive string
	// SourceNames: le voci usano il pacchetto sorgente (Debian, Ubuntu).
	SourceNames bool
}

// matches dice se l'ecosistema di una voce OSV appartiene a e.
func (e Eco) matches(osvEco string) bool {
	if strings.HasPrefix(e.Key, "Red Hat:") {
		// Red Hat divide la distribuzione in flussi: ::baseos, ::appstream, ...
		return osvEco == e.Key || strings.HasPrefix(osvEco, e.Key+"::")
	}
	return osvEco == e.Key
}

// Compare confronta due versioni con le regole del formato.
func (e Eco) Compare(a, b string) int {
	if e.Format == FormatRPM {
		return CompareRPM(a, b)
	}
	return CompareDeb(a, b)
}

// EcoFor ricava l'ecosistema dai campi ID e VERSION_ID di /etc/os-release.
func EcoFor(id, versionID string) (Eco, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	v := strings.TrimSpace(versionID)
	major, _, _ := strings.Cut(v, ".")
	if v == "" {
		return Eco{}, false
	}
	switch id {
	case "debian":
		return Eco{Key: "Debian:" + major, Format: FormatDeb, Archive: "Debian", SourceNames: true}, true
	case "ubuntu":
		key := "Ubuntu:" + v
		if ubuntuLTS(v) {
			key += ":LTS"
		}
		return Eco{Key: key, Format: FormatDeb, Archive: "Ubuntu", SourceNames: true}, true
	case "almalinux":
		return Eco{Key: "AlmaLinux:" + major, Format: FormatRPM, Archive: "AlmaLinux"}, true
	case "rocky":
		return Eco{Key: "Rocky Linux:" + major, Format: FormatRPM, Archive: "Rocky Linux"}, true
	case "rhel":
		return Eco{Key: "Red Hat:enterprise_linux:" + major, Format: FormatRPM, Archive: "Red Hat"}, true
	}
	return Eco{}, false
}

// EcoByKey ricostruisce l'ecosistema dalla chiave salvata.
func EcoByKey(key string) (Eco, bool) {
	switch {
	case strings.HasPrefix(key, "Debian:"):
		return EcoFor("debian", strings.TrimPrefix(key, "Debian:"))
	case strings.HasPrefix(key, "Ubuntu:"):
		v, _, _ := strings.Cut(strings.TrimPrefix(key, "Ubuntu:"), ":")
		return EcoFor("ubuntu", v)
	case strings.HasPrefix(key, "AlmaLinux:"):
		return EcoFor("almalinux", strings.TrimPrefix(key, "AlmaLinux:"))
	case strings.HasPrefix(key, "Rocky Linux:"):
		return EcoFor("rocky", strings.TrimPrefix(key, "Rocky Linux:"))
	case strings.HasPrefix(key, "Red Hat:enterprise_linux:"):
		return EcoFor("rhel", strings.TrimPrefix(key, "Red Hat:enterprise_linux:"))
	}
	return Eco{}, false
}

// Le LTS di Ubuntu escono ad aprile degli anni pari.
func ubuntuLTS(v string) bool {
	y, m, ok := strings.Cut(v, ".")
	return ok && m == "04" && len(y) == 2 && (y[1]-'0')%2 == 0
}

// Event è un estremo di un intervallo di versioni vulnerabili.
type Event struct {
	Introduced   string `json:"i,omitempty"`
	Fixed        string `json:"f,omitempty"`
	LastAffected string `json:"l,omitempty"`
}

// Advisory è una voce OSV ridotta a ciò che serve per il confronto.
type Advisory struct {
	ID       string    `json:"id"`
	CVEs     []string  `json:"cve,omitempty"`
	Summary  string    `json:"s,omitempty"`
	Severity string    `json:"sev"`
	Score    float64   `json:"score,omitempty"` // CVSS v3, se presente
	Note     string    `json:"note,omitempty"`  // es. correzione solo con Ubuntu Pro
	Ranges   [][]Event `json:"r"`
	URL      string    `json:"url,omitempty"`
}

// EcoIndex raccoglie le voci di un ecosistema per nome di pacchetto.
type EcoIndex struct {
	Updated time.Time `json:"updated"`
	// Newest è la modifica più recente tra le voci: se è vecchia, l'archivio
	// sorgente non viene più aggiornato.
	Newest   time.Time              `json:"newest"`
	Source   string                 `json:"source"`
	Entries  int                    `json:"entries"`
	Packages map[string][]*Advisory `json:"packages"`
}

const staleDays = 60

// Stale dice se l'archivio sembra abbandonato: nessuna voce modificata negli
// ultimi 60 giorni (le distribuzioni supportate ne pubblicano ogni settimana).
func (e *EcoIndex) Stale() bool { return EcoMeta{Newest: e.Newest}.Stale() }

// Index è il database locale delle vulnerabilità.
type Index struct {
	Ecosystems map[string]*EcoIndex `json:"ecosystems"`
}

const (
	indexFile = "osv-index.json.gz"
	metaFile  = "osv-meta.json" // riassunto dell'indice, per lo stato senza caricarlo
)

// EcoMeta descrive un ecosistema dell'indice senza le voci.
type EcoMeta struct {
	Updated  time.Time `json:"updated"`
	Newest   time.Time `json:"newest"`
	Source   string    `json:"source"`
	Entries  int       `json:"entries"`
	Packages int       `json:"packages"`
}

// Stale: come EcoIndex.Stale.
func (m EcoMeta) Stale() bool {
	return !m.Newest.IsZero() && time.Since(m.Newest) > staleDays*24*time.Hour
}

// LoadMeta legge il riassunto dell'indice (vuoto se manca). Un indice salvato
// da una versione precedente, senza riassunto, viene letto per intero.
func LoadMeta(dir string) (map[string]EcoMeta, error) {
	b, err := os.ReadFile(filepath.Join(dir, metaFile))
	if errors.Is(err, os.ErrNotExist) {
		idx, err := Load(dir)
		if err != nil {
			return nil, err
		}
		return idx.meta(), nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]EcoMeta{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", metaFile, err)
	}
	return out, nil
}

func (idx *Index) meta() map[string]EcoMeta {
	out := map[string]EcoMeta{}
	for k, e := range idx.Ecosystems {
		out[k] = EcoMeta{Updated: e.Updated, Newest: e.Newest, Source: e.Source, Entries: e.Entries, Packages: len(e.Packages)}
	}
	return out
}

// Load legge l'indice dalla cartella; se manca restituisce un indice vuoto.
func Load(dir string) (*Index, error) {
	idx := &Index{Ecosystems: map[string]*EcoIndex{}}
	f, err := os.Open(filepath.Join(dir, indexFile))
	if errors.Is(err, os.ErrNotExist) {
		return idx, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", indexFile, err)
	}
	if err := json.NewDecoder(zr).Decode(idx); err != nil {
		return nil, fmt.Errorf("%s: %w", indexFile, err)
	}
	if idx.Ecosystems == nil {
		idx.Ecosystems = map[string]*EcoIndex{}
	}
	return idx, nil
}

// Save scrive l'indice in modo atomico.
func (idx *Index) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".index-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	if err := json.NewEncoder(zw).Encode(idx); err != nil {
		tmp.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, indexFile)); err != nil {
		return err
	}
	mb, _ := json.Marshal(idx.meta())
	mt, err := os.CreateTemp(dir, ".meta-*")
	if err != nil {
		return err
	}
	defer os.Remove(mt.Name())
	if _, err := mt.Write(mb); err != nil {
		mt.Close()
		return err
	}
	if err := mt.Close(); err != nil {
		return err
	}
	return os.Rename(mt.Name(), filepath.Join(dir, metaFile))
}

// Match è una vulnerabilità che riguarda una versione installata.
type Match struct {
	*Advisory
	Fixed string // prima versione corretta; vuoto se non c'è ancora una correzione
}

// Lookup restituisce le voci che riguardano pkg alla versione indicata.
func (idx *Index) Lookup(e Eco, pkg, version string) []Match {
	ei := idx.Ecosystems[e.Key]
	if ei == nil || version == "" {
		return nil
	}
	var out []Match
	for _, a := range ei.Packages[pkg] {
		for _, r := range a.Ranges {
			if ok, fixed := affected(e, r, version); ok {
				out = append(out, Match{Advisory: a, Fixed: fixed})
				break
			}
		}
	}
	return out
}

// affected applica l'algoritmo OSV: eventi ordinati per versione, lo stato
// cambia a ogni evento non superiore alla versione installata.
func affected(e Eco, r []Event, v string) (bool, string) {
	type ev struct {
		kind, ver string
	}
	evs := make([]ev, 0, len(r))
	for _, x := range r {
		switch {
		case x.Introduced != "":
			evs = append(evs, ev{"i", x.Introduced})
		case x.Fixed != "":
			evs = append(evs, ev{"f", x.Fixed})
		case x.LastAffected != "":
			evs = append(evs, ev{"l", x.LastAffected})
		}
	}
	cmp := func(a, b string) int {
		switch {
		case a == b:
			return 0
		case a == "0":
			return -1
		case b == "0":
			return 1
		}
		return e.Compare(a, b)
	}
	sort.SliceStable(evs, func(i, j int) bool { return cmp(evs[i].ver, evs[j].ver) < 0 })
	vuln := false
	for _, x := range evs {
		c := cmp(v, x.ver)
		switch x.kind {
		case "i":
			if c >= 0 {
				vuln = true
			}
		case "f":
			if c >= 0 {
				vuln = false
			}
		case "l":
			if c > 0 {
				vuln = false
			}
		}
	}
	if !vuln {
		return false, ""
	}
	// La correzione utile è il primo "fixed" successivo alla versione.
	fixed := ""
	for _, x := range evs {
		if x.kind == "f" && cmp(v, x.ver) < 0 {
			fixed = x.ver
			break
		}
	}
	return true, fixed
}

// --- Aggiornamento ---

// UpdateOptions controlla il download.
type UpdateOptions struct {
	Mirror   string // URL o cartella; vuoto = DefaultOSVMirror
	Client   *http.Client
	Progress func(format string, a ...any)
}

// Update scarica (o legge dal mirror) gli archivi degli ecosistemi indicati e
// aggiorna l'indice nella cartella dir. Gli altri ecosistemi restano com'erano.
func Update(ctx context.Context, dir string, ecos []Eco, o UpdateOptions) (*Index, error) {
	idx, err := Load(dir)
	if err != nil {
		return nil, err
	}
	if o.Mirror == "" {
		o.Mirror = DefaultOSVMirror
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 30 * time.Minute}
	}
	if o.Progress == nil {
		o.Progress = func(string, ...any) {}
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	byArchive := map[string][]Eco{}
	var archives []string
	for _, e := range ecos {
		if byArchive[e.Archive] == nil {
			archives = append(archives, e.Archive)
		}
		byArchive[e.Archive] = append(byArchive[e.Archive], e)
	}
	sort.Strings(archives)
	for _, arch := range archives {
		path, src, cleanup, err := fetchArchive(ctx, dir, arch, o)
		if err != nil {
			return nil, err
		}
		o.Progress("analisi di %s", arch)
		parsed, err := parseArchive(path, byArchive[arch])
		cleanup()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", arch, err)
		}
		for key, ei := range parsed {
			if ei.Entries == 0 {
				return nil, fmt.Errorf("%s: nessuna voce per %s nell'archivio %s", arch, key, src)
			}
			ei.Source = src
			ei.Updated = time.Now().UTC()
			idx.Ecosystems[key] = ei
			o.Progress("%s: %d voci, %d pacchetti, voce più recente del %s", key, ei.Entries, len(ei.Packages), ei.Newest.Format("2006-01-02"))
			if ei.Stale() {
				o.Progress("attenzione: %s non riceve aggiornamenti da oltre %d giorni (archivio sorgente abbandonato?)", key, staleDays)
			}
		}
	}
	return idx, idx.Save(dir)
}

func fetchArchive(ctx context.Context, dir, archive string, o UpdateOptions) (path, src string, cleanup func(), err error) {
	if u, perr := url.Parse(o.Mirror); perr == nil && (u.Scheme == "http" || u.Scheme == "https") {
		src = strings.TrimRight(o.Mirror, "/") + "/" + url.PathEscape(archive) + "/all.zip"
		o.Progress("download di %s", src)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if err != nil {
			return "", "", nil, err
		}
		resp, err := o.Client.Do(req)
		if err != nil {
			return "", "", nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", "", nil, fmt.Errorf("%s: %s", src, resp.Status)
		}
		f, err := os.CreateTemp(dir, ".osv-*.zip")
		if err != nil {
			return "", "", nil, err
		}
		cleanup = func() { os.Remove(f.Name()) }
		if _, err := io.Copy(f, resp.Body); err != nil {
			f.Close()
			cleanup()
			return "", "", nil, fmt.Errorf("%s: %w", src, err)
		}
		if err := f.Close(); err != nil {
			cleanup()
			return "", "", nil, err
		}
		return f.Name(), src, cleanup, nil
	}
	// Mirror locale: <cartella>/<ecosistema>/all.zip oppure <cartella>/<ecosistema>.zip.
	base := strings.TrimPrefix(o.Mirror, "file://")
	for _, p := range []string{filepath.Join(base, archive, "all.zip"), filepath.Join(base, archive+".zip")} {
		if _, err := os.Stat(p); err == nil {
			o.Progress("lettura di %s", p)
			return p, p, func() {}, nil
		}
	}
	return "", "", nil, fmt.Errorf("archivio %s non trovato in %s (atteso %s/all.zip)", archive, base, archive)
}

type osvEntry struct {
	ID        string    `json:"id"`
	Modified  time.Time `json:"modified"`
	Aliases   []string  `json:"aliases"`
	Related   []string  `json:"related"`
	Upstream  []string  `json:"upstream"`
	Summary   string    `json:"summary"`
	Details   string    `json:"details"`
	Withdrawn string    `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string  `json:"type"`
			Events []Event `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
}

// Event si legge dagli eventi OSV con i nomi completi.
func (e *Event) UnmarshalJSON(b []byte) error {
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	*e = Event{Introduced: m["introduced"], Fixed: m["fixed"], LastAffected: m["last_affected"]}
	if v, ok := m["i"]; ok {
		e.Introduced = v
	}
	if v, ok := m["f"]; ok {
		e.Fixed = v
	}
	if v, ok := m["l"]; ok {
		e.LastAffected = v
	}
	return nil
}

func parseArchive(path string, ecos []Eco) (map[string]*EcoIndex, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out := map[string]*EcoIndex{}
	for _, e := range ecos {
		out[e.Key] = &EcoIndex{Packages: map[string][]*Advisory{}}
	}
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		var en osvEntry
		err = json.NewDecoder(io.LimitReader(rc, 64<<20)).Decode(&en)
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		if en.Withdrawn != "" {
			continue
		}
		var adv *Advisory
		hit := map[string]bool{}
		for _, a := range en.Affected {
			for _, e := range ecos {
				if !e.matches(a.Package.Ecosystem) {
					continue
				}
				var ranges [][]Event
				for _, r := range a.Ranges {
					if r.Type == "ECOSYSTEM" && len(r.Events) > 0 {
						ranges = append(ranges, r.Events)
					}
				}
				if len(ranges) == 0 {
					continue
				}
				if adv == nil {
					adv = newAdvisory(&en)
				}
				// Una voce può dare più pacchetti: ognuno con i propri intervalli.
				a2 := *adv
				a2.Ranges = ranges
				if sev := distroSeverity(a.EcosystemSpecific); sev != "" {
					a2.Severity = sev
				}
				if av, _ := a.EcosystemSpecific["availability"].(string); strings.Contains(av, "Pro") {
					a2.Note = "correzione disponibile con Ubuntu Pro"
				}
				ei := out[e.Key]
				ei.Packages[a.Package.Name] = appendAdv(ei.Packages[a.Package.Name], &a2)
				hit[e.Key] = true
			}
		}
		for k := range hit {
			out[k].Entries++
			if en.Modified.After(out[k].Newest) {
				out[k].Newest = en.Modified
			}
		}
	}
	return out, nil
}

// appendAdv aggiunge una voce, unendo gli intervalli se è già presente
// (Red Hat elenca lo stesso pacchetto per più flussi).
func appendAdv(l []*Advisory, a *Advisory) []*Advisory {
	for _, x := range l {
		if x.ID == a.ID {
			x.Ranges = append(x.Ranges, a.Ranges...)
			return l
		}
	}
	return append(l, a)
}

func newAdvisory(en *osvEntry) *Advisory {
	a := &Advisory{ID: en.ID, Summary: en.Summary}
	if a.Summary == "" {
		a.Summary, _, _ = strings.Cut(strings.TrimSpace(en.Details), "\n")
		if len(a.Summary) > 200 {
			a.Summary = a.Summary[:200] + "…"
		}
	}
	seen := map[string]bool{}
	for _, l := range [][]string{{en.ID}, en.Aliases, en.Upstream, en.Related} {
		for _, id := range l {
			if strings.HasPrefix(id, "CVE-") && !seen[id] {
				seen[id] = true
				a.CVEs = append(a.CVEs, id)
			}
		}
	}
	sort.Strings(a.CVEs)
	for _, s := range en.Severity {
		if s.Type == "CVSS_V3" {
			if sc, err := CVSS3Score(s.Score); err == nil && sc > a.Score {
				a.Score = sc
			}
		}
	}
	a.Severity = summarySeverity(en.Summary)
	if a.Severity == "" {
		a.Severity = scoreSeverity(a.Score)
	}
	for _, r := range en.References {
		// Dati esterni: solo indirizzi web, mai javascript: o data:.
		if r.Type == "ADVISORY" && (strings.HasPrefix(r.URL, "https://") || strings.HasPrefix(r.URL, "http://")) {
			a.URL = r.URL
			break
		}
	}
	return a
}

// summarySeverity legge la gravità dal titolo delle errata Red Hat/AlmaLinux/Rocky.
func summarySeverity(s string) string {
	switch {
	case strings.HasPrefix(s, "Critical:"):
		return SevCritical
	case strings.HasPrefix(s, "Important:"):
		return SevHigh
	case strings.HasPrefix(s, "Moderate:"):
		return SevMedium
	case strings.HasPrefix(s, "Low:"):
		return SevLow
	}
	return ""
}

// distroSeverity legge la valutazione della distribuzione (Debian, Ubuntu),
// che tiene conto di come il pacchetto è costruito e usato.
func distroSeverity(m map[string]any) string {
	v, _ := m["urgency"].(string)
	if v == "" {
		v, _ = m["ubuntu_priority"].(string)
	}
	switch strings.TrimSuffix(strings.ToLower(v), "*") {
	case "critical":
		return SevCritical
	case "high":
		return SevHigh
	case "medium":
		return SevMedium
	case "low":
		return SevLow
	case "unimportant", "negligible":
		return SevNegligible
	}
	return ""
}

func scoreSeverity(s float64) string {
	switch {
	case s >= 9:
		return SevCritical
	case s >= 7:
		return SevHigh
	case s >= 4:
		return SevMedium
	case s > 0:
		return SevLow
	}
	return SevUnknown
}
