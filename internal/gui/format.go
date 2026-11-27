package gui

import (
	"encoding/json"
	"fmt"
	"netdesk/internal/store"
	"sort"
	"strconv"
	"strings"
	"time"
)

var kindLabels = map[string]string{
	"vm": "VM", "container": "Container", "hypervisor": "Hypervisor", "netdev": "Apparato di rete",
	"physical": "Fisico", "unknown": "Sconosciuto",
}

var statusLabels = map[string]string{
	"active": "attivo", "provisional": "provvisorio", "stale": "non più visto", "retired": "ritirato",
}

var sevLabels = map[string]string{"critical": "critica", "warning": "avviso", "info": "info"}

var methodLabels = map[string]string{"lldp": "LLDP", "cdp": "CDP", "fdb": "tabella MAC"}

func label(m map[string]string, k string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return k
}

// Kinds e stati nell'ordine dei filtri; "" = tutti.
var (
	kindOrder   = []string{"", "netdev", "hypervisor", "physical", "vm", "container", "unknown"}
	statusOrder = []string{"", "active", "provisional", "stale", "retired"}
)

// optionLabels restituisce le etichette per un Select, con "Tutti" per "".
func optionLabels(keys []string, m map[string]string, all string) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		if k == "" {
			out[i] = all
		} else {
			out[i] = label(m, k)
		}
	}
	return out
}

// keyFor ritrova la chiave da un'etichetta scelta in un Select.
func keyFor(keys []string, m map[string]string, all, chosen string) string {
	for _, k := range keys {
		if (k == "" && chosen == all) || (k != "" && label(m, k) == chosen) {
			return k
		}
	}
	return ""
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04")
}

func fmtTimePtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return fmtTime(*t)
}

// sortKeyTime ordina le date anche quando la colonna mostra il formato breve.
func sortKeyTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func itoa0(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}

// detailText rende leggibile il dettaglio JSON di un finding (senza "name",
// già mostrato come soggetto).
func detailText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return string(raw)
	}
	if _, ok := m["advisories"]; ok {
		return vulnDetailText(m)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		if k != "name" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+": "+valueText(m[k]))
	}
	return strings.Join(parts, " · ")
}

func valueText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []any:
		s := make([]string, len(x))
		for i, e := range x {
			s[i] = valueText(e)
		}
		return strings.Join(s, ", ")
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "sì"
		}
		return "no"
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

// findingSubject restituisce il nome da mostrare e, per un asset, il suo ID.
func findingSubject(subject string, raw json.RawMessage) (text, assetID string) {
	if strings.HasPrefix(subject, "pair:") {
		var m map[string]any
		json.Unmarshal(raw, &m)
		n, _ := m["name"].(string)
		id, _ := m["a"].(string)
		if n == "" {
			n = subject
		}
		return n, id
	}
	if id, pkg, ok := store.VulnSubjectAsset(subject); ok {
		var m map[string]any
		json.Unmarshal(raw, &m)
		n, _ := m["asset"].(string)
		if n == "" {
			n = id
		}
		return n + " · " + pkg, id
	}
	if id, ok := strings.CutPrefix(subject, "asset:"); ok {
		var m map[string]any
		json.Unmarshal(raw, &m)
		if n, ok := m["name"].(string); ok && n != "" {
			return n, id
		}
		return id, id
	}
	return subject, ""
}

// statsText rende le statistiche di una scansione come "chiave n".
func statsText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if f, ok := v.(float64); ok && f == 0 {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %s", k, valueText(m[k]))
	}
	return strings.Join(parts, ", ")
}

// ackText descrive l'accettazione di un'incongruenza.
func ackText(f store.FindingRow) string {
	if f.AckAt == nil {
		return ""
	}
	s := f.AckNote
	if f.AckBy != "" {
		s = f.AckBy + ": " + s
	}
	switch {
	case f.AckUntil != nil && !f.Accepted:
		s += " (scaduta il " + f.AckUntil.Local().Format("2006-01-02") + ")"
	case f.AckUntil != nil:
		s += " (fino al " + f.AckUntil.Local().Format("2006-01-02") + ")"
	}
	return s
}

// vulnDetailText riassume un pacchetto vulnerabile: versioni, numero di
// vulnerabilità e le prime CVE.
func vulnDetailText(m map[string]any) string {
	s := valueText(m["version"])
	if f := valueText(m["fixed"]); f != "" {
		s += " → " + f
	}
	n, _ := m["count"].(float64)
	s += fmt.Sprintf(" · %d vulnerabilità", int(n))
	if sev := valueText(m["severity"]); sev != "" {
		s += " (" + label(vulnSevLabels, sev) + ")"
	}
	if cves, ok := m["cves"].([]any); ok && len(cves) > 0 {
		list := make([]string, 0, 3)
		for i, c := range cves {
			if i == 3 {
				break
			}
			list = append(list, valueText(c))
		}
		s += " · " + strings.Join(list, " ")
		if len(cves) > 3 {
			s += fmt.Sprintf(" (+%d)", len(cves)-3)
		}
	}
	return s
}
