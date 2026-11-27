package main

// netdesk help: la guida in linea nel terminale.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"netdesk/internal/help"
	"netdesk/internal/version"
)

func cmdHelp(w io.Writer, args []string) error {
	if len(args) == 0 {
		fmt.Fprintf(w, "%s — guida in linea\n\nArgomenti (netdesk help ARGOMENTO):\n\n", version.Banner())
		for _, t := range help.Topics() {
			fmt.Fprintf(w, "  %-16s %s\n", t.ID, t.Title)
		}
		fmt.Fprintln(w, "\nCercare nella guida: netdesk help --search PAROLE")
		fmt.Fprintln(w, "La stessa guida è nella GUI (F1) e in netdesk serve su /help/.")
		return nil
	}
	if args[0] == "--search" || args[0] == "-s" {
		q := strings.Join(args[1:], " ")
		if strings.TrimSpace(q) == "" {
			return errors.New("uso: netdesk help --search PAROLE")
		}
		res := help.Search(q)
		if len(res) == 0 {
			return fmt.Errorf("nessun argomento contiene %q", q)
		}
		for _, r := range res {
			fmt.Fprintf(w, "%-16s %s\n                 %s\n", r.Topic.ID, r.Topic.Title, r.Snippet)
		}
		return nil
	}
	q := strings.Join(args, " ")
	t, ok := help.Find(q)
	if !ok {
		if res := help.Search(q); len(res) > 0 {
			var ids []string
			for _, r := range res {
				ids = append(ids, r.Topic.ID)
			}
			return fmt.Errorf("argomento %q inesistente; ne parlano: %s", q, strings.Join(ids, ", "))
		}
		return fmt.Errorf("argomento %q inesistente: netdesk help per l'elenco", q)
	}
	_, err := io.WriteString(w, help.Text(t))
	return err
}
