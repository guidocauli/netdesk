package help

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"netdesk/internal/collector"
	"netdesk/internal/config"
	"netdesk/internal/store"
)

// La guida deve restare coerente con il codice: questi test falliscono se si
// aggiunge un comando, un'opzione, una regola o un endpoint senza documentarlo.

func topic(t *testing.T, id string) Topic {
	t.Helper()
	tp, ok := Get(id)
	if !ok {
		t.Fatalf("argomento %q assente", id)
	}
	return tp
}

func TestTopicsWellFormed(t *testing.T) {
	ts := Topics()
	if len(ts) < 15 {
		t.Fatalf("argomenti: %d", len(ts))
	}
	seen := map[string]bool{}
	for _, tp := range ts {
		if seen[tp.ID] {
			t.Errorf("ID ripetuto: %s", tp.ID)
		}
		seen[tp.ID] = true
		if !strings.HasPrefix(tp.Body, "# ") || tp.Title == "" || tp.Title == tp.ID {
			t.Errorf("%s: manca il titolo", tp.ID)
		}
		if strings.Contains(tp.Body, "\t") {
			t.Errorf("%s: tabulazioni nel testo", tp.ID)
		}
		// Codice in un titolo o in un grassetto vuole un carattere grassetto
		// monospazio, che non tutti i temi della GUI hanno.
		for _, line := range strings.Split(tp.Body, "\n") {
			if strings.HasPrefix(line, "#") && strings.Contains(line, "`") {
				t.Errorf("%s: codice in un titolo: %q", tp.ID, line)
			}
			if regexp.MustCompile("\\*\\*[^*]*`[^*]*\\*\\*").MatchString(line) {
				t.Errorf("%s: codice in un grassetto: %q", tp.ID, line)
			}
		}
	}
	if ts[0].ID != "introduzione" {
		t.Errorf("il primo argomento deve essere l'introduzione: %s", ts[0].ID)
	}
	if !strings.Contains(ts[0].Body, "Guido Cauli <guido.cauli@gmail.com>") {
		t.Error("credits assenti dall'introduzione")
	}
}

func TestLinksResolve(t *testing.T) {
	for _, tp := range Topics() {
		for _, l := range Links(tp) {
			if _, ok := Get(l); !ok {
				t.Errorf("%s: collegamento a %q inesistente", tp.ID, l)
			}
		}
		// Un collegamento scritto male (help:Gestione, spazi) non verrebbe riconosciuto.
		for _, m := range regexp.MustCompile(`\]\(help:([^)]*)\)`).FindAllStringSubmatch(tp.Body, -1) {
			if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(m[1]) {
				t.Errorf("%s: collegamento malformato %q", tp.ID, m[1])
			}
		}
	}
	for view, id := range ForView {
		if _, ok := Get(id); !ok {
			t.Errorf("scheda %s: argomento %q inesistente", view, id)
		}
	}
}

func TestFindAndSearch(t *testing.T) {
	if tp, ok := Find("gestione"); !ok || tp.ID != "gestione" {
		t.Error("Find per ID")
	}
	if tp, ok := Find("REST API"); !ok || tp.ID != "api" {
		t.Error("Find per titolo")
	}
	if tp, ok := Find("corr"); !ok || tp.ID != "correlazione" {
		t.Error("Find per prefisso")
	}
	if _, ok := Find("s"); ok {
		t.Error("prefisso ambiguo accettato")
	}
	if _, ok := Find(""); ok {
		t.Error("ricerca vuota")
	}
	r := Search("token https")
	if len(r) == 0 {
		t.Fatal("ricerca senza risultati")
	}
	for _, x := range r {
		b := strings.ToLower(x.Topic.Body)
		if !strings.Contains(b, "token") || !strings.Contains(b, "https") {
			t.Errorf("%s non contiene tutte le parole", x.Topic.ID)
		}
	}
	if Search("parolachenonesiste") != nil || Search("  ") != nil {
		t.Error("ricerca che non dovrebbe trovare nulla")
	}
	for _, x := range Search("token") {
		if strings.ContainsAny(x.Snippet, "`*") || strings.Contains(x.Snippet, "help:") {
			t.Errorf("estratto con markdown: %q", x.Snippet)
		}
	}
	if r := Search("doppioni"); r[0].Topic.ID != "correlazione" {
		t.Errorf("il titolo deve pesare di più: %s", r[0].Topic.ID)
	}
}

func TestRendering(t *testing.T) {
	tp := topic(t, "introduzione")
	if s := Text(tp); strings.Contains(s, "help:") || !strings.Contains(s, "(netdesk help sorgenti)") {
		t.Errorf("testo per il terminale: collegamenti non convertiti")
	}
	h, err := HTML(tp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h, `href="/help/sorgenti"`) || strings.Contains(h, "help:") {
		t.Error("HTML: collegamenti non convertiti")
	}
	// Il credits contiene <...>: deve uscire come testo, non come tag.
	if strings.Contains(h, "<guido.cauli@gmail.com>") {
		t.Error("HTML grezzo passato")
	}
	api := topic(t, "api")
	h, _ = HTML(api)
	if !strings.Contains(h, "<pre><code>") {
		t.Error("blocco di codice non reso")
	}
	cfg := topic(t, "configurazione")
	if h, _ := HTML(cfg); !strings.Contains(h, "<h2>") {
		t.Error("intestazioni non rese")
	}
}

// Ogni chiave della configurazione di esempio è spiegata.
func TestConfigDocumented(t *testing.T) {
	body := topic(t, "configurazione").Body
	keyRe := regexp.MustCompile(`(?m)^\s*#?\s*(?:- )?([a-z_]+):`)
	skip := map[string]bool{"zones": true, "timing": true, "max_rate": true, "exclude": true, "fdb_max_macs": true,
		"arp_unknown": true, "flavor": true, "base_dn": true, "format": true, "v6": true, "unknown": true,
		"known_hosts": true, "host_key": true,
		"sqlite": true, "mysql": true, "postgres": true} // esempi di DSN nei commenti
	for _, m := range keyRe.FindAllStringSubmatch(config.Sample, -1) {
		k := m[1]
		if skip[k] {
			continue // opzioni di collettore: in "sorgenti"
		}
		if !strings.Contains(body, k) {
			t.Errorf("chiave di configurazione %q non documentata", k)
		}
	}
}

// Ogni collettore registrato e ogni opzione letta dal suo codice sono descritti.
func TestCollectorsDocumented(t *testing.T) {
	body := topic(t, "sorgenti").Body
	for _, k := range collector.Kinds() {
		if !strings.Contains(body, "## "+k) {
			t.Errorf("collettore %q non documentato", k)
		}
	}
	optRe := regexp.MustCompile(`Options\["([a-z_0-9]+)"\]`)
	files, _ := os.ReadDir("../collector")
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		src, _ := os.ReadFile("../collector/" + f.Name())
		for _, m := range optRe.FindAllStringSubmatch(string(src), -1) {
			if !strings.Contains(body, "`"+m[1]) {
				t.Errorf("%s: opzione %q non documentata", f.Name(), m[1])
			}
		}
	}
}

// Ogni regola di riconciliazione è spiegata.
func TestRulesDocumented(t *testing.T) {
	body := topic(t, "riconciliazione").Body
	for rule := range store.RuleDescription {
		if !strings.Contains(body, "**"+rule+"**") {
			t.Errorf("regola %q non documentata", rule)
		}
	}
}

// Ogni rotta dell'API è nel riferimento.
func TestAPIDocumented(t *testing.T) {
	body := topic(t, "api").Body
	routeRe := regexp.MustCompile(`HandleFunc\("(GET|POST|DELETE) (/api/v1/[^"]+)"`)
	for _, f := range []string{"../api/api.go", "../api/manage.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range routeRe.FindAllStringSubmatch(string(src), -1) {
			p := m[2]
			// I percorsi con {id} sono descritti per esteso o con "...": basta il suffisso.
			short := p[strings.LastIndex(p, "/"):]
			if !strings.Contains(body, p) && !strings.Contains(body, "..."+short) {
				t.Errorf("rotta %s %s non documentata", m[1], p)
			}
		}
	}
}

// Ogni comando dell'uso di netdesk è nel riferimento della riga di comando.
func TestCLIDocumented(t *testing.T) {
	body := topic(t, "cli").Body
	src, err := os.ReadFile("../../cmd/netdesk/main.go")
	if err != nil {
		t.Fatal(err)
	}
	usage := string(src)
	usage = usage[strings.Index(usage, "Comandi:"):strings.Index(usage, "Variabili d'ambiente:")]
	cmdRe := regexp.MustCompile(`(?m)^  ([a-z]+)`)
	for _, m := range cmdRe.FindAllStringSubmatch(usage, -1) {
		if !strings.Contains(body, "`"+m[1]) && !strings.Contains(body, "- `"+m[1]) {
			t.Errorf("comando %q non documentato", m[1])
		}
	}
	for _, sub := range []string{"vulns update", "vulns check", "vulns list", "vulns status", "vulns self", "db create", "db status", "db password"} {
		if !strings.Contains(body, sub) {
			t.Errorf("%s non documentato", sub)
		}
	}
	for _, sub := range []string{"show", "edit", "confirm", "retire", "reactivate", "merge", "split", "distinct", "packages"} {
		if !strings.Contains(body, "asset "+sub) {
			t.Errorf("asset %s non documentato", sub)
		}
	}
}
