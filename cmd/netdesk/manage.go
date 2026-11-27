package main

// Comandi di gestione: asset, incongruenze, reti, registro.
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
	"time"

	"github.com/google/uuid"

	"netdesk/internal/backend"
	"netdesk/internal/config"
	"netdesk/internal/store"
)

// usageError è un messaggio d'uso restituito come errore.
type usageError string

func (u usageError) Error() string { return string(u) }

func cliActor() string { return "cli:" + backend.User() }

// parseMixed accetta i flag anche dopo gli argomenti posizionali
// (netdesk asset edit web01 --owner x).
func parseMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// resolveAsset accetta un ID o un nome (esatto, senza distinzione di
// maiuscole) che identifichi un solo asset.
func resolveAsset(ctx context.Context, st *store.Store, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if _, err := uuid.Parse(ref); err == nil {
		return ref, nil
	}
	if ref == "" {
		return "", errors.New("indicare l'asset (ID o nome)")
	}
	var match []store.AssetRow
	for _, status := range []string{"", "retired"} {
		rows, err := st.ListAssets(ctx, store.AssetFilter{Query: ref, Status: status})
		if err != nil {
			return "", err
		}
		for _, r := range rows {
			if strings.EqualFold(r.Name, ref) {
				match = append(match, r)
			}
		}
	}
	switch len(match) {
	case 0:
		return "", fmt.Errorf("nessun asset si chiama %q", ref)
	case 1:
		return match[0].ID, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d asset si chiamano %q, indicare l'ID:", len(match), ref)
	for _, m := range match {
		fmt.Fprintf(&b, "\n  %s  %s  %s  %s", m.ID, m.Kind, m.Status, strings.Join(m.IPs, ", "))
	}
	return "", errors.New(b.String())
}

const assetUsage = `uso: netdesk asset <azione> ...
  show <asset> [--json]                       scheda completa
  edit <asset> [--name N] [--unlock] [--owner O] [--notes T] [--kind K]
                                              modifica (un nome nuovo resta bloccato
                                              contro le scansioni; --unlock lo libera)
  confirm <asset> [--kind K] [--name N]       conferma un provvisorio
  retire <asset>                              ritira (dismesso)
  reactivate <asset>                          riattiva
  merge <asset> --into <asset>                unisce il primo nel secondo
  split <asset> --ref <riferimento>           stacca un riferimento in un asset nuovo
  distinct <asset> <asset>                    non sono la stessa macchina
  packages <asset> [--changes] [--json]       pacchetti installati (sorgente ssh) e,
                                              con --changes, gli ultimi aggiornamenti
<asset> è un ID o un nome univoco.`

func cmdAsset(ctx context.Context, cfg *config.Config, args []string) error {
	if len(args) == 0 {
		return usageError(assetUsage)
	}
	action, args := args[0], args[1:]
	fs := flag.NewFlagSet("asset "+action, flag.ContinueOnError)
	name := fs.String("name", "", "nome")
	unlock := fs.Bool("unlock", false, "lascia aggiornare il nome alle scansioni")
	owner := fs.String("owner", "", "proprietario (\"-\" per toglierlo)")
	notes := fs.String("notes", "", "note (\"-\" per toglierle)")
	kind := fs.String("kind", "", "tipo: physical, vm, container, netdev, hypervisor, unknown")
	into := fs.String("into", "", "asset di destinazione")
	ref := fs.String("ref", "", "riferimento di sorgente")
	asJSON := fs.Bool("json", false, "output JSON")
	changes := fs.Bool("changes", false, "con packages: mostra gli aggiornamenti")
	pos, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	need := 1
	if action == "distinct" {
		need = 2
	}
	if len(pos) != need {
		return usageError(assetUsage)
	}
	st := openStore(cfg, true)
	defer st.Close()
	id, err := resolveAsset(ctx, st, pos[0])
	if err != nil {
		return err
	}
	actor := cliActor()
	switch action {
	case "show":
		d, err := st.GetAsset(ctx, id)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(d)
		}
		return printAsset(d)
	case "packages":
		pl, err := st.ListPackages(ctx, id)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(pl)
		}
		return printPackages(pl, *changes)
	case "edit":
		var p store.AssetPatch
		if set["name"] {
			p.Name = name
		}
		if *unlock {
			f := false
			p.NameLocked = &f
		}
		for _, x := range []struct {
			flag string
			v    *string
			dst  **string
		}{{"owner", owner, &p.Owner}, {"notes", notes, &p.Notes}, {"kind", kind, &p.Kind}} {
			if set[x.flag] {
				v := *x.v
				if v == "-" {
					v = ""
				}
				*x.dst = &v
			}
		}
		if p == (store.AssetPatch{}) {
			return errors.New("nessuna modifica: usare --name, --unlock, --owner, --notes o --kind")
		}
		err = st.UpdateAsset(ctx, id, p, actor)
	case "confirm":
		err = st.ConfirmAsset(ctx, id, *kind, *name, actor)
	case "retire":
		err = st.RetireAsset(ctx, id, actor)
	case "reactivate":
		err = st.ReactivateAsset(ctx, id, actor)
	case "merge":
		if *into == "" {
			return errors.New("indicare --into: l'asset che resta")
		}
		dst, err2 := resolveAsset(ctx, st, *into)
		if err2 != nil {
			return err2
		}
		err = st.MergeAssets(ctx, id, dst, actor)
	case "split":
		if *ref == "" {
			return errors.New("indicare --ref: il riferimento da staccare (vedi asset show)")
		}
		var nid string
		nid, err = st.SplitRef(ctx, id, *ref, actor)
		if err == nil {
			fmt.Println("nuovo asset:", nid)
		}
	case "distinct":
		other, err2 := resolveAsset(ctx, st, pos[1])
		if err2 != nil {
			return err2
		}
		err = st.MarkDistinct(ctx, id, other, actor)
	default:
		return usageError(assetUsage)
	}
	if err == nil {
		fmt.Println("fatto")
	}
	return err
}

func printAsset(d *store.AssetDetail) error {
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(tw, "%s\t%s\n", k, strings.ReplaceAll(v, "\n", "\n\t"))
		}
	}
	name := d.Name
	if d.NameLocked {
		name += "  (nome bloccato)"
	}
	row("Nome", name)
	row("ID", d.ID)
	row("Tipo", d.Kind)
	row("Stato", d.Status)
	row("SO", d.OS)
	row("Indirizzi", strings.Join(d.IPs, ", "))
	row("Ospitato su", d.HostedOn)
	row("Proprietario", d.Owner)
	row("Note", d.Notes)
	row("Riferimenti", strings.Join(d.Refs, "\n"))
	row("Ultimo visto", d.LastSeen.Local().Format("2006-01-02 15:04"))
	if d.Vulns > 0 {
		row("Vulnerabilità", fmt.Sprintf("%d pacchetti vulnerabili (critici: %d), netdesk vulns list --asset %s", d.Vulns, d.VulnsCritical, d.ID))
	}
	for _, f := range d.FindingList {
		if f.Rule == store.RuleVulnerable {
			continue
		}
		state := ""
		if f.Accepted {
			state = " (accettata)"
		}
		row("Incongruenza", f.Rule+state+"  "+f.ID)
	}
	return tw.Flush()
}

const findingUsage = `uso: netdesk finding <azione> <id>
  accept <id> --note "motivo" [--until AAAA-MM-GG]   accetta il rischio
  unaccept <id>                                      revoca l'accettazione`

func cmdFinding(ctx context.Context, cfg *config.Config, args []string) error {
	if len(args) == 0 {
		return usageError(findingUsage)
	}
	action, args := args[0], args[1:]
	fs := flag.NewFlagSet("finding "+action, flag.ContinueOnError)
	note := fs.String("note", "", "motivo dell'accettazione")
	until := fs.String("until", "", "scadenza, AAAA-MM-GG (fine giornata, ora locale) o RFC 3339")
	pos, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError(findingUsage)
	}
	st := openStore(cfg, true)
	defer st.Close()
	switch action {
	case "accept":
		var u *time.Time
		if *until != "" {
			t, err := parseUntil(*until)
			if err != nil {
				return err
			}
			u = &t
		}
		err = st.AckFinding(ctx, pos[0], *note, u, cliActor())
	case "unaccept":
		err = st.UnackFinding(ctx, pos[0], cliActor())
	default:
		return usageError(findingUsage)
	}
	if err == nil {
		fmt.Println("fatto")
	}
	return err
}

// parseUntil accetta una data (vale fino a fine giornata, ora locale) o un istante RFC 3339.
func parseUntil(s string) (time.Time, error) {
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		return t.Add(24*time.Hour - time.Second), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("scadenza %q non valida: usare AAAA-MM-GG", s)
}

const networksUsage = `uso: netdesk networks <azione>
  sync                                   importa le reti dichiarate nella configurazione
  list [--json]                          elenca le reti con il numero di indirizzi
  add <CIDR> [--vlan N] [--vni N] [--name N] [--site S] [--gateway IP]
  edit <CIDR|ID> [--vlan N] [--vni N] [--name N] [--site S] [--gateway IP]
                                         (i campi non indicati restano come sono)
  rm <CIDR|ID>                           elimina una rete dichiarata`

func cmdNetworks(ctx context.Context, cfg *config.Config, args []string) error {
	if len(args) == 0 {
		return usageError(networksUsage)
	}
	action, args := args[0], args[1:]
	fs := flag.NewFlagSet("networks "+action, flag.ContinueOnError)
	vlan := fs.Int("vlan", 0, "VLAN")
	vni := fs.Int("vni", 0, "VNI VXLAN")
	name := fs.String("name", "", "nome")
	site := fs.String("site", "", "sito")
	gw := fs.String("gateway", "", "gateway")
	asJSON := fs.Bool("json", false, "output JSON")
	pos, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	st := openStore(cfg, true)
	defer st.Close()
	find := func(ref string) (*store.NetworkRow, error) {
		nets, err := st.ListNetworks(ctx)
		if err != nil {
			return nil, err
		}
		for i, n := range nets {
			if n.ID == ref || n.CIDR == ref {
				return &nets[i], nil
			}
		}
		return nil, fmt.Errorf("rete %q non trovata", ref)
	}
	switch {
	case action == "list" && len(pos) == 0:
		nets, err := st.ListNetworks(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(nets)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "RETE\tVLAN\tVNI\tNOME\tSITO\tGATEWAY\tORIGINE\tIP")
		for _, n := range nets {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", n.CIDR, zeroBlank(n.VLANID), zeroBlank(n.VNI), n.Name, n.Site, n.Gateway, n.Origin, n.IPs)
		}
		return tw.Flush()
	case action == "add" && len(pos) == 1:
		id, err := st.AddNetwork(ctx, store.NetworkInput{CIDR: pos[0], VLANID: *vlan, VNI: *vni, Name: *name, Site: *site, Gateway: *gw}, cliActor())
		if err == nil {
			fmt.Println("rete creata:", id)
		}
		return err
	case action == "edit" && len(pos) == 1:
		n, err := find(pos[0])
		if err != nil {
			return err
		}
		in := store.NetworkInput{VLANID: n.VLANID, VNI: n.VNI, Name: n.Name, Site: n.Site, Gateway: n.Gateway}
		if set["vlan"] {
			in.VLANID = *vlan
		}
		if set["vni"] {
			in.VNI = *vni
		}
		if set["name"] {
			in.Name = *name
		}
		if set["site"] {
			in.Site = *site
		}
		if set["gateway"] {
			in.Gateway = *gw
		}
		if err := st.UpdateNetwork(ctx, n.ID, in, cliActor()); err != nil {
			return err
		}
		fmt.Println("fatto")
		return nil
	case action == "rm" && len(pos) == 1:
		n, err := find(pos[0])
		if err != nil {
			return err
		}
		if err := st.DeleteNetwork(ctx, n.ID, cliActor()); err != nil {
			return err
		}
		fmt.Println("fatto")
		return nil
	}
	return usageError(networksUsage)
}

func zeroBlank(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

func cmdActions(ctx context.Context, cfg *config.Config, args []string) error {
	fs := flag.NewFlagSet("actions", flag.ContinueOnError)
	limit := fs.Int("limit", 100, "numero di voci (al massimo 10000)")
	target := fs.String("target", "", "solo un soggetto, es. asset:ID o finding:ID")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limit < 1 || *limit > 10000 {
		return fmt.Errorf("--limit fra 1 e 10000")
	}
	st := openStore(cfg, true)
	defer st.Close()
	rows, err := st.ListActions(ctx, *limit, *target)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(rows)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "QUANDO\tCHI\tAZIONE\tSOGGETTO\tESITO")
	for _, a := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.At.Local().Format("2006-01-02 15:04:05"), a.Actor, a.Action, a.Target, a.Result)
	}
	return tw.Flush()
}
