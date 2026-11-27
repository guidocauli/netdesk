package main

// Comandi per le vulnerabilità note (CVE): database locale, controllo dei
// pacchetti, elenco, controllo di NetDesk stesso.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"netdesk/internal/config"
	"netdesk/internal/ops"
	"netdesk/internal/store"
	"netdesk/internal/vuln"
	"netdesk/internal/vulnops"
)

const vulnsUsage = `uso: netdesk vulns <azione>
  update [--from CARTELLA]   scarica (o importa da un mirror) il database OSV
                             delle distribuzioni usate dagli asset
  check                      confronta i pacchetti con il database e aggiorna
                             le incongruenze
  list [--asset A] [--min S] [--fixable] [--all] [--q TESTO] [--json]
                             vulnerabilità trovate; senza --all solo quelle che
                             superano la soglia (vulns.min_severity)
  status [--json]            database locale e storico dei controlli
  self [--db URL] [--summary] [--json] [eseguibile...]
                             controlla NetDesk stesso con il database di Go;
                             --summary: una riga per modulo da aggiornare
S: critical, high, medium, low, unknown, negligible.`

func cmdVulns(ctx context.Context, cfg *config.Config, args []string) error {
	if len(args) == 0 {
		return usageError(vulnsUsage)
	}
	action, args := args[0], args[1:]
	fs := flag.NewFlagSet("vulns "+action, flag.ContinueOnError)
	from := fs.String("from", "", "cartella o URL del mirror OSV")
	asset := fs.String("asset", "", "asset (ID o nome)")
	min := fs.String("min", "", "gravità minima")
	fixable := fs.Bool("fixable", false, "solo con correzione disponibile")
	all := fs.Bool("all", false, "anche sotto la soglia")
	query := fs.String("q", "", "pacchetto, CVE, identificativo o asset")
	db := fs.String("db", "", "database di Go (https:// o file://)")
	summary := fs.Bool("summary", false, "con self: una riga per modulo")
	asJSON := fs.Bool("json", false, "output JSON")
	pos, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if action == "self" {
		return cmdVulnsSelf(ctx, cfg, *db, *asJSON, *summary, pos)
	}
	if len(pos) != 0 {
		return usageError(vulnsUsage)
	}
	st := openStore(cfg, true)
	defer st.Close()
	switch action {
	case "update":
		return ops.UpdateVulnDB(ctx, cfg, st, *from, printLine)
	case "check":
		cs, rs, err := vulnops.Check(ctx, st, cfg, cliActor())
		if err != nil {
			return err
		}
		printCheck(cs)
		fmt.Printf("riconciliazione: %d finding aperti (%d nuovi, %d risolti, %d accettazioni revocate per CVE nuove)\n",
			rs.Open, rs.Opened, rs.Closed, rs.Reopened)
		return nil
	case "list":
		f := store.VulnFilter{MinSeverity: *min, FixableOnly: *fixable, Query: *query}
		if *asset != "" {
			if f.AssetID, err = resolveAsset(ctx, st, *asset); err != nil {
				return err
			}
		}
		rows, err := st.ListVulns(ctx, f)
		if err != nil {
			return err
		}
		if !*all {
			kept := rows[:0]
			for _, r := range rows {
				if r.Reported {
					kept = append(kept, r)
				}
			}
			rows = kept
		}
		if *asJSON {
			return printJSON(rows)
		}
		return printVulns(rows)
	case "status":
		s, err := vulnops.GetStatus(ctx, st, cfg)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(s)
		}
		return printVulnStatus(s)
	}
	return usageError(vulnsUsage)
}

func printCheck(cs *store.VulnCheckStats) { fmt.Println(ops.DescribeCheck(cs)) }

var sevIT = map[string]string{vuln.SevCritical: "critica", vuln.SevHigh: "alta", vuln.SevMedium: "media", vuln.SevLow: "bassa",
	vuln.SevUnknown: "non valutata", vuln.SevNegligible: "trascurabile"}

func printVulns(rows []store.VulnRow) error {
	if len(rows) == 0 {
		fmt.Println("nessuna vulnerabilità")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "GRAVITÀ\tCVSS\tASSET\tPACCHETTO\tVERSIONE\tCORREZIONE\tID\tCVE")
	for _, r := range rows {
		score := ""
		if r.Score > 0 {
			score = fmt.Sprintf("%.1f", r.Score)
		}
		fixed := r.Fixed
		if fixed == "" {
			fixed = "-"
		}
		cves := strings.Join(r.CVEs, " ")
		if len(r.CVEs) > 3 {
			cves = strings.Join(r.CVEs[:3], " ") + fmt.Sprintf(" (+%d)", len(r.CVEs)-3)
		}
		if r.ID == cves {
			cves = ""
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", sevIT[r.Severity], score, r.AssetName, r.Package, r.Version, fixed, r.ID, cves)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Printf("%d vulnerabilità\n", len(rows))
	return nil
}

func printVulnStatus(s *vulnops.Status) error {
	fmt.Printf("database: %s\n", s.Dir)
	if len(s.DB) == 0 {
		fmt.Println("  vuoto: eseguire netdesk vulns update")
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if len(s.DB) > 0 {
		fmt.Fprintln(tw, "  ECOSISTEMA\tSCARICATO\tVOCE PIÙ RECENTE\tVOCI\tPACCHETTI\tORIGINE")
	}
	for _, d := range s.DB {
		newest := d.Newest.Format("2006-01-02")
		if d.Abandoned {
			newest += " (archivio fermo)"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t%d\t%s\n", d.Ecosystem, d.Updated.Local().Format("2006-01-02 15:04"), newest, d.Entries, d.Packages, d.Source)
	}
	tw.Flush()
	if s.Stale {
		fmt.Println("  attenzione: database da aggiornare (più vecchio di 7 giorni o archivio sorgente fermo)")
	}
	if len(s.Missing) > 0 {
		fmt.Printf("  mancano: %s\n", strings.Join(s.Missing, ", "))
	}
	min := s.Policy.MinSeverity
	if min == "" {
		min = "low"
	}
	fmt.Printf("soglia: %s; senza correzione: %v; dopo le scansioni: %v\n", min, s.Policy.IncludeUnfixed, s.AutoScan)
	if len(s.Checks) == 0 {
		fmt.Println("nessun controllo eseguito")
		return nil
	}
	fmt.Println("ultimi controlli:")
	tw = tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	for _, c := range s.Checks {
		fmt.Fprintf(tw, "  %s\t%s\t%d asset\t%d pacchetti\t%d vulnerabilità\n", c.CheckedAt.Local().Format("2006-01-02 15:04"), c.Actor, c.Assets, c.Packages, c.Matches)
	}
	return tw.Flush()
}

func cmdVulnsSelf(ctx context.Context, cfg *config.Config, db string, asJSON, summary bool, bins []string) error {
	if db == "" {
		db = cfg.Vulns.GoDB
	}
	var reports []*vuln.SelfReport
	if len(bins) == 0 {
		res, err := vulnops.Self(ctx, db, true)
		if err != nil {
			return err
		}
		reports = res.Reports
		for _, e := range res.Errors {
			fmt.Fprintln(os.Stderr, "netdesk: "+e)
		}
	} else {
		for _, b := range bins {
			r, err := vuln.CheckSelf(ctx, b, db)
			if err != nil {
				return err
			}
			reports = append(reports, r)
		}
	}
	if asJSON {
		return printJSON(reports)
	}
	if summary {
		return printSelfSummary(reports)
	}
	called := 0
	for _, r := range reports {
		fmt.Printf("%s (%s), database %s del %s\n", r.Binary, r.GoVersion, r.DB, r.DBDate)
		if len(r.Findings) == 0 {
			fmt.Println("  nessuna vulnerabilità nota")
			continue
		}
		for _, f := range r.Findings {
			where := "codice presente ma non usato"
			if f.Called() {
				where = "funzioni usate: " + strings.Join(f.Functions, ", ")
				called++
			}
			fix := "nessuna correzione"
			if f.Fixed != "" {
				fix = "corretta in " + f.Fixed
			}
			fmt.Printf("  %s %s: %s\n    %s %s, %s; %s\n", f.ID, strings.Join(f.Aliases, " "), f.Summary, f.Module, f.Version, fix, where)
		}
	}
	if called > 0 {
		return fmt.Errorf("%d vulnerabilità nel codice usato da NetDesk: ricompilare con le versioni corrette", called)
	}
	return nil
}

func printPackages(pl *store.PackageList, changes bool) error {
	if pl.Seen == nil {
		return errors.New("nessun inventario dei pacchetti per questo asset (serve una sorgente ssh)")
	}
	fmt.Printf("%d pacchetti, %s, letti il %s da %s\n", len(pl.Packages), orDash(pl.Ecosystem), pl.Seen.Local().Format("2006-01-02 15:04"), pl.Ref)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	if changes {
		if len(pl.Changes) == 0 {
			fmt.Println("nessuna variazione registrata")
			return nil
		}
		fmt.Fprintln(tw, "QUANDO\tPACCHETTO\tPRIMA\tDOPO")
		for _, c := range pl.Changes {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.At.Local().Format("2006-01-02 15:04"), strings.TrimPrefix(c.Field, "package:"), orDash(c.Old), orDash(c.New))
		}
		return tw.Flush()
	}
	fmt.Fprintln(tw, "PACCHETTO\tARCH\tVERSIONE\tSORGENTE")
	for _, p := range pl.Packages {
		src := p.Source
		if src == p.Name {
			src = ""
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Name, p.Arch, p.Version, src)
	}
	return tw.Flush()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// printSelfSummary stampa, per ogni eseguibile, i moduli da aggiornare:
//
//	dist/x/netdesk (go1.26.0):
//	  stdlib v1.26.0 -> v1.26.11: 47 vulnerabilità, codice usato (GO-2026-4599, ...)
func printSelfSummary(reports []*vuln.SelfReport) error {
	used := 0
	for _, r := range reports {
		mods := r.ByModule()
		if len(mods) == 0 {
			fmt.Printf("%s (%s): nessuna vulnerabilità nota\n", r.Binary, r.GoVersion)
			continue
		}
		fmt.Printf("%s (%s):\n", r.Binary, r.GoVersion)
		for _, m := range mods {
			fix := "nessuna correzione"
			if m.Fixed != "" {
				fix = m.Fixed
			}
			use := "codice non usato"
			if m.Used {
				use = "codice usato"
				used++
			}
			ids := m.IDs
			more := ""
			if len(ids) > 4 {
				more = fmt.Sprintf(", +%d", len(ids)-4)
				ids = ids[:4]
			}
			fmt.Printf("  %s %s -> %s: %d vulnerabilità, %s (%s%s)\n", m.Module, m.Version, fix, len(m.IDs), use, strings.Join(ids, ", "), more)
		}
	}
	if used > 0 {
		return fmt.Errorf("moduli con vulnerabilità nel codice usato da NetDesk: %d (aggiornarli e ricompilare)", used)
	}
	return nil
}
