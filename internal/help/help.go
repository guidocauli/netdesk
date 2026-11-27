// Package help contiene la guida in linea di NetDesk: un insieme di
// argomenti in markdown, incorporati nei binari e mostrati dalla GUI (F1),
// dalla riga di comando (netdesk help) e dall'interfaccia web (/help/).
// I collegamenti fra argomenti si scrivono [testo](help:argomento).
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package help

import (
	"bytes"
	"embed"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

//go:embed it/*.md
var files embed.FS

// Topic è un argomento della guida.
type Topic struct {
	ID    string // es. "gestione"
	Title string // dalla prima riga "# Titolo"
	Body  string // markdown completo, titolo compreso
}

var topics []Topic

func init() {
	entries, err := fs.ReadDir(files, "it")
	if err != nil {
		panic(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, n := range names {
		b, err := files.ReadFile(path.Join("it", n))
		if err != nil {
			panic(err)
		}
		body := strings.ReplaceAll(string(b), "\r\n", "\n")
		id := strings.TrimSuffix(n, ".md")
		if i := strings.IndexByte(id, '-'); i > 0 && strings.TrimLeftFunc(id[:i], unicode.IsDigit) == "" {
			id = id[i+1:]
		}
		title := id
		if first, _, _ := strings.Cut(body, "\n"); strings.HasPrefix(first, "# ") {
			title = strings.TrimSpace(first[2:])
		}
		topics = append(topics, Topic{ID: id, Title: title, Body: body})
	}
}

// Topics restituisce gli argomenti nell'ordine della guida.
func Topics() []Topic { return append([]Topic(nil), topics...) }

// Get restituisce un argomento per ID.
func Get(id string) (Topic, bool) {
	for _, t := range topics {
		if t.ID == id {
			return t, true
		}
	}
	return Topic{}, false
}

// Find cerca un argomento per ID, titolo o prefisso univoco dell'uno o dell'altro.
func Find(q string) (Topic, bool) {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return Topic{}, false
	}
	var hits []Topic
	for _, t := range topics {
		id, title := strings.ToLower(t.ID), strings.ToLower(t.Title)
		if id == q || title == q {
			return t, true
		}
		if strings.HasPrefix(id, q) || strings.HasPrefix(title, q) {
			hits = append(hits, t)
		}
	}
	if len(hits) == 1 {
		return hits[0], true
	}
	return Topic{}, false
}

// Result è un argomento trovato da Search, con un estratto.
type Result struct {
	Topic   Topic
	Snippet string
	Hits    int
}

// Search cerca tutte le parole di q (senza distinzione di maiuscole) e ordina
// per numero di occorrenze, con un peso maggiore per il titolo.
func Search(q string) []Result {
	words := strings.Fields(strings.ToLower(q))
	if len(words) == 0 {
		return nil
	}
	var out []Result
	for _, t := range topics {
		body := strings.ToLower(t.Body)
		title := strings.ToLower(t.Title)
		score, ok := 0, true
		for _, w := range words {
			n := strings.Count(body, w)
			if n == 0 {
				ok = false
				break
			}
			score += n
			if strings.Contains(title, w) {
				score += 20
			}
		}
		if ok {
			out = append(out, Result{Topic: t, Snippet: snippet(t.Body, words[0]), Hits: score})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Hits > out[j].Hits })
	return out
}

// snippet restituisce la riga (ripulita) in cui compare per prima la parola.
func snippet(body, word string) string {
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "# ") {
			continue
		}
		if strings.Contains(strings.ToLower(line), word) {
			return plainText(line)
		}
	}
	return ""
}

// plainText toglie la sintassi markdown da una riga (per gli estratti).
func plainText(line string) string {
	line = linkRe.ReplaceAllString(line, "$1")
	line = strings.NewReplacer("**", "", "`", "").Replace(line)
	line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "-#*> "))
	// Corsivo *così*: resta solo il testo.
	line = regexp.MustCompile(`\*([^*\s][^*]*)\*`).ReplaceAllString(line, "$1")
	return line
}

var linkRe = regexp.MustCompile(`\[([^\]]+)\]\(help:([a-z0-9-]+)\)`)

// Links restituisce gli argomenti citati con [testo](help:argomento).
func Links(t Topic) []string {
	var out []string
	for _, m := range linkRe.FindAllStringSubmatch(t.Body, -1) {
		out = append(out, m[2])
	}
	return out
}

// PlainLinks sostituisce i collegamenti interni con "testo (netdesk help argomento)"
// per il terminale.
func PlainLinks(s string) string {
	return linkRe.ReplaceAllString(s, "$1 (netdesk help $2)")
}

// Text è l'argomento per il terminale.
func Text(t Topic) string { return PlainLinks(t.Body) }

// WebLinks riscrive i collegamenti interni verso le pagine web della guida.
func WebLinks(s string) string {
	return linkRe.ReplaceAllString(s, "[$1](/help/$2)")
}

// HTML converte l'argomento in HTML per l'interfaccia web. Il markdown è
// della guida (non dati raccolti) e goldmark non lascia passare HTML grezzo.
func HTML(t Topic) (string, error) {
	var buf bytes.Buffer
	md := goldmark.New(goldmark.WithExtensions(extension.Table))
	if err := md.Convert([]byte(WebLinks(t.Body)), &buf); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// ForView associa le schede della GUI all'argomento della guida (F1).
var ForView = map[string]string{
	"Riepilogo":     "gui",
	"Mappa":         "mappa",
	"Inventario":    "gestione",
	"Indirizzi":     "gui",
	"Reti":          "gestione",
	"VLAN":          "gui",
	"VXLAN":         "gui",
	"Incongruenze":  "riconciliazione",
	"Vulnerabilità": "vulnerabilita",
	"Collegamenti":  "gui",
	"Scansioni":     "sorgenti",
	"Registro":      "gestione",
}
