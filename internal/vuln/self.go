// Package vuln cerca le vulnerabilità note (CVE) di NetDesk stesso e dei
// pacchetti installati sugli asset.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
	"golang.org/x/vuln/scan"
)

// DefaultGoDB è il database ufficiale delle vulnerabilità di Go.
const DefaultGoDB = "https://vuln.go.dev"

// SelfFinding è una vulnerabilità trovata in un eseguibile di NetDesk.
type SelfFinding struct {
	ID      string   `json:"id"`      // GO-AAAA-NNNN
	Aliases []string `json:"aliases"` // CVE, GHSA
	Summary string   `json:"summary"`
	Module  string   `json:"module"` // "stdlib" per la libreria standard
	Version string   `json:"version"`
	Fixed   string   `json:"fixed,omitempty"`
	// Level: "symbol" se l'eseguibile contiene una funzione vulnerabile,
	// "package" o "module" se c'è solo il codice che la contiene.
	Level     string   `json:"level"`
	Functions []string `json:"functions,omitempty"`
}

// Called dice se l'eseguibile contiene davvero il codice vulnerabile.
func (f SelfFinding) Called() bool { return f.Level == "symbol" }

// SelfReport è l'esito del controllo di un eseguibile.
type SelfReport struct {
	Binary    string        `json:"binary"`
	GoVersion string        `json:"go_version,omitempty"`
	DB        string        `json:"db"`
	DBDate    string        `json:"db_date,omitempty"`
	Findings  []SelfFinding `json:"findings"`
}

// Executables restituisce l'eseguibile in uso e, se presenti nella stessa
// cartella, gli altri programmi di NetDesk.
func Executables() []string {
	self, err := os.Executable()
	if err != nil {
		return nil
	}
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	out := []string{self}
	dir := filepath.Dir(self)
	for _, name := range []string{"netdesk", "netdesk-gui", "netdesk.exe", "netdesk-gui.exe"} {
		p := filepath.Join(dir, name)
		if p == self {
			continue
		}
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out
}

// CheckSelf controlla un eseguibile Go con govulncheck in modalità binaria.
// db è l'URL del database (https://, o file:// per una copia locale).
func CheckSelf(ctx context.Context, binary, db string) (*SelfReport, error) {
	if db == "" {
		db = DefaultGoDB
	}
	var out, errb bytes.Buffer
	cmd := scan.Command(ctx, "-mode=binary", "-format=json", "-db", db, binary)
	cmd.Stdin = strings.NewReader("")
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	err := cmd.Wait()
	rep, perr := parseSelf(&out)
	if perr != nil {
		return nil, perr
	}
	if err != nil && len(rep.Findings) == 0 {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("govulncheck su %s: %s", binary, msg)
	}
	rep.Binary = binary
	if rep.DB == "" {
		rep.DB = db
	}
	return rep, nil
}

type selfMsg struct {
	Config *struct {
		DB             string `json:"db"`
		DBLastModified string `json:"db_last_modified"`
	} `json:"config"`
	SBOM *struct {
		GoVersion string `json:"go_version"`
	} `json:"SBOM"`
	OSV *struct {
		ID      string   `json:"id"`
		Aliases []string `json:"aliases"`
		Summary string   `json:"summary"`
		Details string   `json:"details"`
	} `json:"osv"`
	Finding *struct {
		OSV          string `json:"osv"`
		FixedVersion string `json:"fixed_version"`
		Trace        []struct {
			Module   string `json:"module"`
			Version  string `json:"version"`
			Package  string `json:"package"`
			Function string `json:"function"`
			Receiver string `json:"receiver"`
		} `json:"trace"`
	} `json:"finding"`
}

// parseSelf legge il flusso JSON di govulncheck. Per ogni vulnerabilità tiene
// il livello più preciso trovato (funzione > pacchetto > modulo).
func parseSelf(r io.Reader) (*SelfReport, error) {
	rep := &SelfReport{}
	osvs := map[string]*selfMsg{}
	byID := map[string]*SelfFinding{}
	rank := map[string]int{"module": 1, "package": 2, "symbol": 3}
	dec := json.NewDecoder(r)
	for {
		var m selfMsg
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("risposta di govulncheck non valida: %w", err)
		}
		switch {
		case m.Config != nil:
			rep.DB = m.Config.DB
			if len(m.Config.DBLastModified) >= 10 {
				rep.DBDate = m.Config.DBLastModified[:10]
			}
		case m.SBOM != nil:
			rep.GoVersion = m.SBOM.GoVersion
		case m.OSV != nil:
			mm := m
			osvs[m.OSV.ID] = &mm
		case m.Finding != nil && len(m.Finding.Trace) > 0:
			fr := m.Finding.Trace[0]
			level := "module"
			switch {
			case fr.Function != "":
				level = "symbol"
			case fr.Package != "":
				level = "package"
			}
			f := byID[m.Finding.OSV]
			if f == nil {
				f = &SelfFinding{ID: m.Finding.OSV, Module: fr.Module, Version: fr.Version, Fixed: m.Finding.FixedVersion, Level: level}
				byID[f.ID] = f
			}
			if rank[level] > rank[f.Level] {
				f.Level = level
			}
			if fr.Function != "" {
				fn := fr.Package + "." + fr.Function
				if fr.Receiver != "" {
					fn = fr.Package + "." + strings.TrimPrefix(fr.Receiver, "*") + "." + fr.Function
				}
				if !contains(f.Functions, fn) {
					f.Functions = append(f.Functions, fn)
				}
			}
		}
	}
	for id, f := range byID {
		if o := osvs[id]; o != nil {
			f.Aliases = o.OSV.Aliases
			f.Summary = o.OSV.Summary
			if f.Summary == "" {
				f.Summary, _, _ = strings.Cut(o.OSV.Details, "\n")
			}
		}
		sort.Strings(f.Functions)
		rep.Findings = append(rep.Findings, *f)
	}
	sort.Slice(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Called() != b.Called() {
			return a.Called()
		}
		return a.ID < b.ID
	})
	return rep, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ModuleSummary riassume le vulnerabilità di un modulo (o della libreria
// standard) in un eseguibile: è ciò che va aggiornato.
type ModuleSummary struct {
	Module  string   `json:"module"`
	Version string   `json:"version"`
	Fixed   string   `json:"fixed,omitempty"` // versione che le corregge tutte; vuota se qualcuna non ha correzione
	IDs     []string `json:"ids"`
	Used    bool     `json:"used"` // almeno una riguarda codice usato
}

// ByModule raggruppa le vulnerabilità per modulo, prima quelle con codice usato.
func (r *SelfReport) ByModule() []ModuleSummary {
	idx := map[string]int{}
	var out []ModuleSummary
	noFix := map[string]bool{}
	for _, f := range r.Findings {
		i, ok := idx[f.Module]
		if !ok {
			i = len(out)
			idx[f.Module] = i
			out = append(out, ModuleSummary{Module: f.Module, Version: f.Version})
		}
		m := &out[i]
		m.IDs = append(m.IDs, f.ID)
		m.Used = m.Used || f.Called()
		if f.Fixed == "" {
			noFix[f.Module] = true
		} else if m.Fixed == "" || semver.Compare(canonical(f.Fixed), canonical(m.Fixed)) > 0 {
			m.Fixed = f.Fixed
		}
	}
	for i := range out {
		if noFix[out[i].Module] {
			out[i].Fixed = ""
		}
		sort.Strings(out[i].IDs)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Used != out[j].Used {
			return out[i].Used
		}
		return out[i].Module < out[j].Module
	})
	return out
}

// canonical rende confrontabili anche le versioni della libreria standard (go1.26.1).
func canonical(v string) string {
	if !strings.HasPrefix(v, "v") {
		v = "v" + strings.TrimPrefix(v, "go")
	}
	return v
}
