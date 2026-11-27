package web

// Pagine della guida in linea (/help/), generate dal server dal markdown
// incorporato: niente JavaScript, stessa CSP e stesso foglio di stile.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"html/template"
	"net/http"
	"strings"

	"netdesk/internal/help"
	"netdesk/internal/version"
)

var helpPage = template.Must(template.New("help").Parse(`<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} — Guida di NetDesk</title>
<link rel="icon" href="/favicon.png">
<link rel="stylesheet" href="/style.css">
</head>
<body class="help">
<header class="top">
  <a class="brand" href="/"><img src="/favicon.png" alt="" width="28" height="28"><span>NetDesk</span></a>
  <nav><a href="/">Interfaccia</a><a href="/help/"{{if .Index}} class="active"{{end}}>Guida</a><a href="/help/tutto">Tutta la guida</a></nav>
</header>
<div class="help-layout">
<aside class="help-toc">
{{range .Topics}}<a href="/help/{{.ID}}"{{if eq .ID $.Current}} class="active"{{end}}>{{.Title}}</a>
{{end}}</aside>
<main class="help-body">{{.Body}}</main>
</div>
<footer>{{.Credits}}</footer>
</body>
</html>
`))

type helpData struct {
	Title, Current, Credits string
	Index                   bool
	Topics                  []help.Topic
	Body                    template.HTML
}

// HelpHandler serve /help/ (indice), /help/ARGOMENTO e /help/tutto.
func HelpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "metodo non consentito", http.StatusMethodNotAllowed)
			return
		}
		id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/help"), "/")
		d := helpData{Topics: help.Topics(), Credits: version.Banner(), Current: id}
		var parts []help.Topic
		switch id {
		case "":
			d.Index, d.Title = true, "Guida"
			parts = []help.Topic{d.Topics[0]}
			d.Current = d.Topics[0].ID
		case "tutto":
			d.Title, parts = "Tutta la guida", d.Topics
		default:
			t, ok := help.Get(id)
			if !ok {
				http.NotFound(w, r)
				return
			}
			d.Title, parts = t.Title, []help.Topic{t}
		}
		var b strings.Builder
		for _, t := range parts {
			h, err := help.HTML(t)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			// HTML generato dal markdown della guida (non dai dati raccolti);
			// goldmark non lascia passare HTML grezzo.
			b.WriteString(`<section id="` + template.HTMLEscapeString(t.ID) + `">` + h + `</section>`)
		}
		d.Body = template.HTML(b.String())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", CSP)
		w.Header().Set("Cache-Control", "no-cache")
		helpPage.Execute(w, d)
	})
}
