// Package correlate decide quali osservazioni descrivono lo stesso asset.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package correlate

import (
	"net"
	"strings"
)

// Decision è l'esito del confronto tra due identità.
type Decision string

const (
	Merge     Decision = "merge"     // unione automatica
	Candidate Decision = "candidate" // da confermare a mano
	NoLink    Decision = "none"      // nessun legame
)

// Thresholds sono le soglie di punteggio; i valori predefiniti
// corrispondono al livello "medio" scelto per reti conosciute e gestite.
type Thresholds struct {
	Merge     float64 `yaml:"merge"`
	Candidate float64 `yaml:"candidate"`
	// ManualOnly disattiva l'unione automatica: anche sopra la soglia "merge"
	// le coppie sono solo proposte.
	ManualOnly bool `yaml:"manual_only,omitempty"`
}

// DefaultThresholds è il livello medio.
var DefaultThresholds = Thresholds{Merge: 0.80, Candidate: 0.50}

// Identity raccoglie le chiavi con cui una sorgente descrive una macchina.
type Identity struct {
	Ref      string // es. proxmox:pve07/vm/142, nmap:10.10.5.20
	VMUUID   string
	BIOSUUID string
	Serial   string
	MACs     []string
	FQDN     string
	FQDNs    []string // altri nomi completi (es. dai record DNS diretti)
	IPs      []string
}

// Result è l'esito con il punteggio e le chiavi concordi.
type Result struct {
	Score    float64
	Decision Decision
	Matched  []string
}

// Compare confronta due identità secondo la gerarchia di chiavi:
// UUID, MAC globale + seconda chiave, MAC da solo, FQDN coerente, IP + nome.
func Compare(a, b Identity, t Thresholds) Result {
	var matched []string
	eq := func(x, y string) bool { return x != "" && strings.EqualFold(x, y) }

	if eq(a.VMUUID, b.VMUUID) || eq(a.BIOSUUID, b.BIOSUUID) {
		return decide(1.0, []string{"uuid"}, t)
	}

	mac, macGlobal := sharedMAC(a.MACs, b.MACs)
	serial := eq(a.Serial, b.Serial)
	fqdn := eq(trimDot(a.FQDN), trimDot(b.FQDN)) || sharesName(a.FQDNs, b.FQDNs)
	ip := shares(a.IPs, b.IPs)

	if mac != "" {
		matched = append(matched, "mac")
	}
	if serial {
		matched = append(matched, "serial")
	}
	if fqdn {
		matched = append(matched, "fqdn")
	}
	if ip {
		matched = append(matched, "ip")
	}

	var score float64
	switch {
	case mac != "" && macGlobal && (fqdn || serial):
		score = 0.90
	case serial && fqdn:
		score = 0.85
	case mac != "" && macGlobal:
		score = 0.65
	case mac != "": // MAC "locally administered": non basta mai per unire
		score = 0.50
		if fqdn || serial {
			score = 0.60
		}
	case serial:
		score = 0.70
	case fqdn:
		score = 0.60
	case ip:
		score = 0.30
	}
	return decide(score, matched, t)
}

func decide(score float64, matched []string, t Thresholds) Result {
	r := Result{Score: score, Matched: matched, Decision: NoLink}
	switch {
	case score >= t.Merge:
		r.Decision = Merge
	case score >= t.Candidate:
		r.Decision = Candidate
	}
	return r
}

// sharedMAC restituisce il primo MAC in comune e se è globale (non
// "locally administered" e non multicast).
func sharedMAC(a, b []string) (string, bool) {
	set := map[string]bool{}
	for _, m := range a {
		if hw, err := net.ParseMAC(m); err == nil {
			set[hw.String()] = true
		}
	}
	for _, m := range b {
		hw, err := net.ParseMAC(m)
		if err != nil || !set[hw.String()] {
			continue
		}
		return hw.String(), hw[0]&0x02 == 0 && hw[0]&0x01 == 0
	}
	return "", false
}

func shares(a, b []string) bool {
	set := map[string]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, y := range b {
		if set[y] {
			return true
		}
	}
	return false
}

func sharesName(a, b []string) bool {
	set := make(map[string]bool, len(a))
	for _, x := range a {
		if x = strings.ToLower(trimDot(x)); x != "" {
			set[x] = true
		}
	}
	for _, y := range b {
		if set[strings.ToLower(trimDot(y))] {
			return true
		}
	}
	return false
}

func trimDot(s string) string { return strings.TrimSuffix(s, ".") }
