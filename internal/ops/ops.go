// Package ops raccoglie le operazioni di NetDesk che scrivono nel database
// (raccolta dalle sorgenti, riconciliazione, retention, import delle reti,
// database delle vulnerabilità), in comune tra riga di comando, GUI e
// server.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package ops

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/model"
	"netdesk/internal/store"
	"netdesk/internal/vuln"
	"netdesk/internal/vulnops"
)

// Logf riceve l'avanzamento, una riga per chiamata.
type Logf func(format string, args ...any)

func (l Logf) p(format string, args ...any) {
	if l != nil {
		l(format, args...)
	}
}

// KindInfo descrive un tipo di sorgente per le interfacce.
type KindInfo struct {
	Kind        string
	Label       string
	Target      string   // cosa mettere come destinazione
	Example     string   // esempio di destinazione
	CredKind    string   // tipo di credenziale ("" = nessuna)
	CredNeeded  bool     // senza credenziale non funziona
	NoCred      bool     // non usa credenziali
	Profiles    []string // profili ammessi (il primo è il predefinito)
	Options     []string // opzioni più usate
	Description string
}

// Kinds sono i tipi di sorgente, nell'ordine in cui proporli.
var Kinds = []KindInfo{
	{Kind: "nmap", Label: "Rete (nmap)", Target: "reti o host: CIDR, intervalli, nomi separati da spazi", Example: "192.168.1.0/24", NoCred: true,
		Profiles: []string{"discovery", "quick", "full"}, Options: []string{"ports", "exclude", "timing", "max_rate"},
		Description: "Scopre gli host attivi e, con i profili quick e full, porte e servizi. Serve nmap installato; full richiede root."},
	{Kind: "ssh", Label: "Server Linux/Unix (SSH)", Target: "host o reti da interrogare via SSH", Example: "srv01.lan 10.0.0.0/28",
		CredKind: "ssh", CredNeeded: true, Options: []string{"port", "parallel", "timeout_s", "host_key", "known_hosts"},
		Description: "Interfacce, indirizzi, sistema operativo e pacchetti installati (per il controllo delle vulnerabilità)."},
	{Kind: "snmp", Label: "Switch e router (SNMP)", Target: "dispositivi o reti", Example: "sw-core.lan",
		CredKind: "snmp", CredNeeded: true, Options: []string{"port", "timeout_s", "arp", "arp_unknown", "fdb_max_macs"},
		Description: "Porte, VLAN, tabelle ARP e FDB, vicini LLDP/CDP."},
	{Kind: "arista", Label: "Switch Arista (eAPI)", Target: "switch da interrogare via eAPI", Example: "leaf1.lan leaf2.lan",
		CredKind: "arista", CredNeeded: true, Options: []string{"arp_unknown", "fdb_max_macs"},
		Description: "Porte, VLAN, VXLAN/EVPN, ARP, FDB e vicini LLDP via eAPI."},
	{Kind: "proxmox", Label: "Proxmox VE", Target: "URL dell'API del cluster", Example: "https://pve1.lan:8006",
		CredKind: "proxmox", CredNeeded: true, Options: []string{"import_sdn"},
		Description: "Nodi, macchine virtuali e container, con reti, bridge e SDN."},
	{Kind: "vsphere", Label: "VMware vSphere", Target: "URL dell'SDK di vCenter o dell'host ESXi", Example: "https://vcenter.lan/sdk",
		CredKind: "vsphere", CredNeeded: true,
		Description: "Host ESXi e macchine virtuali con le loro schede di rete."},
	{Kind: "ldap", Label: "Directory (LDAP, FreeIPA, AD)", Target: "URL del server LDAP", Example: "ldaps://ipa.lan",
		CredKind: "ldap", CredNeeded: true, Options: []string{"flavor", "base_dn", "filter", "starttls", "page_size"},
		Description: "Computer registrati nella directory, per riconciliarli con quelli visti in rete."},
	{Kind: "dns", Label: "DNS (trasferimento di zona)", Target: "server DNS (porta facoltativa)", Example: "ns1.lan",
		CredKind: "dns", Options: []string{"zones"},
		Description: "Record A, AAAA, PTR e CNAME delle zone indicate (AXFR, con TSIG facoltativo)."},
	{Kind: "dhcp", Label: "Lease DHCP", CredKind: "", Target: "file dei lease (isc, dnsmasq) o URL dell'API Kea", Example: "/var/lib/dhcp/dhcpd.leases",
		Options:     []string{"format", "v6", "unknown"},
		Description: "Associazioni IP-MAC dai lease di ISC dhcpd o dnsmasq (file) o di Kea (API); options.format è obbligatoria."},
	{Kind: "opnsense", Label: "Firewall OPNsense", Target: "URL dell'API", Example: "https://fw.lan",
		CredKind: "opnsense", CredNeeded: true, Options: []string{"unknown"},
		Description: "Interfacce, VLAN, tabella ARP e lease DHCP del firewall."},
}

// Kind restituisce la descrizione di un tipo; ok = false se sconosciuto.
func Kind(k string) (KindInfo, bool) {
	for _, i := range Kinds {
		if i.Kind == k {
			return i, true
		}
	}
	return KindInfo{Kind: k, Label: k}, false
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidateSource controlla una sorgente prima di salvarla o di usarla.
func ValidateSource(s collector.Source) error {
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("nome %q non valido: lettere, cifre, punto, trattino e trattino basso, al massimo 64", s.Name)
	}
	if _, err := collector.Get(s.Kind); err != nil {
		return err
	}
	info, _ := Kind(s.Kind)
	t := strings.TrimSpace(s.Target)
	if t == "" {
		return errors.New("manca la destinazione")
	}
	if strings.ContainsAny(t, "\x00\r\n") {
		return errors.New("destinazione non valida")
	}
	switch s.Kind {
	case "proxmox", "vsphere", "opnsense":
		u, err := url.Parse(t)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("destinazione: serve un URL http(s)://, per esempio %s", info.Example)
		}
	case "ldap":
		u, err := url.Parse(t)
		if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
			return fmt.Errorf("destinazione: serve un URL ldap:// o ldaps://, per esempio %s", info.Example)
		}
	case "nmap", "ssh", "snmp", "dns", "arista":
		for _, f := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if strings.HasPrefix(f, "-") {
				return fmt.Errorf("destinazione %q: le opzioni non si passano come destinazione", f)
			}
			if !validHostSpec(f) {
				return fmt.Errorf("destinazione %q: né host, né indirizzo, né rete CIDR, né intervallo", f)
			}
		}
	}
	if len(info.Profiles) > 0 && s.Profile != "" {
		ok := false
		for _, p := range info.Profiles {
			ok = ok || p == s.Profile
		}
		if !ok {
			return fmt.Errorf("profilo %q sconosciuto per %s (%s)", s.Profile, s.Kind, strings.Join(info.Profiles, ", "))
		}
	}
	switch s.Kind {
	case "dns":
		if strings.TrimSpace(s.Options["zones"]) == "" {
			return errors.New("DNS: servono le zone da trasferire (opzione zones)")
		}
	case "dhcp":
		switch s.Options["format"] {
		case "kea":
			if !strings.HasPrefix(t, "http://") && !strings.HasPrefix(t, "https://") {
				return errors.New("DHCP Kea: la destinazione è l'URL dell'API, per esempio https://kea.lan:8000/")
			}
		case "isc", "dnsmasq":
		default:
			return errors.New("DHCP: l'opzione format deve essere kea, isc o dnsmasq")
		}
	}
	if info.NoCred && s.Credential != "" {
		return fmt.Errorf("%s non usa credenziali", info.Label)
	}
	if info.CredNeeded && s.Credential == "" {
		return fmt.Errorf("%s richiede una credenziale", info.Label)
	}
	for k, v := range s.Options {
		if !regexp.MustCompile(`^[a-z][a-z0-9_]*$`).MatchString(k) || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("opzione %q non valida", k)
		}
	}
	return nil
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?$`)

// validHostSpec accetta host, indirizzi, reti CIDR e intervalli nmap
// (10.0.0.1-20, 10.0.0-3.*).
func validHostSpec(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return validHostSpec(h)
	}
	if hostRe.MatchString(s) {
		return true
	}
	return regexp.MustCompile(`^[0-9*,\-]+(\.[0-9*,\-]+){3}(/[0-9]+)?$`).MatchString(s)
}

// NeedsVault dice se qualche sorgente usa una credenziale.
func NeedsVault(sources []collector.Source) bool {
	for _, s := range sources {
		if s.Credential != "" {
			return true
		}
	}
	return false
}

// Select sceglie le sorgenti della configurazione: "all" = tutte quelle
// attive, altrimenti per nome.
func Select(cfg *config.Config, names ...string) ([]collector.Source, error) {
	var out []collector.Source
	for _, n := range names {
		found := false
		for _, s := range cfg.Sources {
			if (n == "all" && s.IsEnabled()) || s.Name == n {
				out = append(out, s)
				found = true
			}
		}
		if !found {
			if n == "all" {
				return nil, errors.New("nessuna sorgente attiva nella configurazione")
			}
			return nil, fmt.Errorf("nessuna sorgente %q nella configurazione", n)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("nessuna sorgente scelta")
	}
	return out, nil
}

// ScanReport riassume una raccolta.
type ScanReport struct {
	Sources int
	Failed  []string
}

// Scan raccoglie dalle sorgenti e, se almeno una riesce, controlla le
// vulnerabilità, riconcilia e applica la retention.
func Scan(ctx context.Context, cfg *config.Config, st *store.Store, vault *creds.Vault, sources []collector.Source, log Logf) (*ScanReport, error) {
	rep := &ScanReport{Sources: len(sources)}
	// Prima di toccare il database: tipi e credenziali di tutte le sorgenti.
	for _, src := range sources {
		if _, err := collector.Get(src.Kind); err != nil {
			return rep, fmt.Errorf("sorgente %s: %w", src.Name, err)
		}
		if src.Credential != "" {
			if vault == nil {
				return rep, fmt.Errorf("sorgente %s: serve l'archivio delle credenziali", src.Name)
			}
			if _, ok := vault.Entries[src.Credential]; !ok {
				return rep, fmt.Errorf("sorgente %s: credenziale %s non trovata", src.Name, src.Credential)
			}
		}
	}
	for _, src := range sources {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		c, _ := collector.Get(src.Kind)
		var cred *creds.Entry
		if src.Credential != "" {
			e := vault.Entries[src.Credential]
			cred = &e
		}
		log.p("%s: raccolta da %s (%s)…", src.Name, src.Target, src.Kind)
		sc, err := st.StartScan(ctx, src.Kind, src.Target, src.Profile)
		if err != nil {
			return rep, err
		}
		t0 := time.Now()
		res, err := c.Collect(ctx, src, cred)
		if err != nil {
			st.FinishScan(context.WithoutCancel(ctx), sc, "failed", map[string]string{"error": err.Error()})
			log.p("%s: non riuscita: %v", src.Name, err)
			rep.Failed = append(rep.Failed, src.Name)
			continue
		}
		stats, err := st.Ingest(ctx, sc, res)
		if err != nil {
			st.FinishScan(context.WithoutCancel(ctx), sc, "failed", map[string]string{"error": err.Error()})
			return rep, fmt.Errorf("%s: salvataggio: %w", src.Name, err)
		}
		status := "ok"
		if len(res.Warnings) > 0 {
			status = "partial"
		}
		st.FinishScan(ctx, sc, status, stats)
		log.p("%s: %s (%s)", src.Name, DescribeStats(stats), time.Since(t0).Round(time.Millisecond))
		for _, w := range res.Warnings {
			log.p("  attenzione: %s", w)
		}
	}
	if len(rep.Failed) < len(sources) {
		if err := AutoVulnCheck(ctx, cfg, st, log); err != nil {
			return rep, err
		}
		if _, err := Reconcile(ctx, cfg, st, log); err != nil {
			return rep, err
		}
		if _, err := Prune(ctx, cfg, st, log, true); err != nil {
			return rep, err
		}
	}
	if len(rep.Failed) > 0 {
		return rep, fmt.Errorf("%d sorgenti non riuscite: %s", len(rep.Failed), strings.Join(rep.Failed, ", "))
	}
	return rep, nil
}

// DescribeStats riassume solo i valori significativi di una raccolta.
func DescribeStats(st *store.IngestStats) string {
	var parts []string
	for _, x := range []struct {
		n    int
		what string
	}{
		{st.AssetsNew, "asset nuovi"}, {st.AssetsSeen, "asset già noti"}, {st.Attached, "agganciati ad asset noti"},
		{st.Provisional, "provvisori"}, {st.InterfacesNew, "interfacce nuove"}, {st.IPsNew, "IP nuovi"},
		{st.IPsSeen, "IP confermati"}, {st.IPsRemoved, "IP rimossi"}, {st.ServicesNew, "servizi nuovi"}, {st.DNSNew, "record DNS nuovi"},
		{st.DNSRemoved, "record DNS rimossi"}, {st.NetworksNew, "reti importate"}, {st.DirNew, "oggetti di directory nuovi"},
		{st.DirRemoved, "oggetti di directory rimossi"}, {st.LinksNew, "collegamenti L2 nuovi"},
		{st.LinksSeen, "collegamenti L2 confermati"}, {st.LinksRemoved, "collegamenti L2 rimossi"},
		{st.LinksUnresolved, "collegamenti verso dispositivi sconosciuti"}, {st.Bindings, "associazioni IP-MAC"}, {st.Changes, "cambiamenti"},
		{st.Packages, "pacchetti inventariati"}, {st.PackagesChanged, "pacchetti installati, aggiornati o rimossi"},
	} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", x.n, x.what))
		}
	}
	if len(parts) == 0 {
		return "nessuna novità"
	}
	return strings.Join(parts, ", ")
}

// Reconcile confronta sorgenti e DNS e aggiorna i finding.
func Reconcile(ctx context.Context, cfg *config.Config, st *store.Store, log Logf) (*store.ReconcileStats, error) {
	rs, err := st.Reconcile(ctx, cfg.Reconcile.StaleDays)
	if err != nil {
		return nil, err
	}
	log.p("riconciliazione: %d finding aperti (%d nuovi, %d risolti), %d provvisori assorbiti, %d asset non più visti, %d doppioni uniti",
		rs.Open, rs.Opened, rs.Closed, rs.Retired, rs.Stale, rs.Merged)
	return rs, nil
}

// Prune applica la retention alle osservazioni grezze; quiet non scrive
// nulla se non c'era niente da togliere.
func Prune(ctx context.Context, cfg *config.Config, st *store.Store, log Logf, quiet bool) (int64, error) {
	n, err := st.PruneObservations(ctx, cfg.Retention.ObservationDays)
	if err != nil {
		return 0, err
	}
	if n > 0 || !quiet {
		log.p("retention: %d osservazioni più vecchie di %d giorni rimosse", n, cfg.Retention.ObservationDays)
	}
	return n, nil
}

// SyncNetworks importa le reti dichiarate nella configurazione.
func SyncNetworks(ctx context.Context, cfg *config.Config, st *store.Store, log Logf) (int, error) {
	n := 0
	for _, nw := range cfg.Networks {
		nw := nw
		if nw.Origin == "" {
			nw.Origin = model.OriginDeclared
		}
		created, err := st.EnsureNetwork(ctx, &nw)
		if err != nil {
			return n, err
		}
		if created {
			n++
		}
	}
	log.p("%d reti nuove, %d già presenti", n, len(cfg.Networks)-n)
	return n, nil
}

// AutoVulnCheck confronta i pacchetti con il database locale dopo una
// raccolta (vulns.auto_check).
func AutoVulnCheck(ctx context.Context, cfg *config.Config, st *store.Store, log Logf) error {
	if !cfg.Vulns.AutoCheck() {
		return nil
	}
	ecos, err := st.PackageEcosystems(ctx)
	if err != nil || len(ecos) == 0 {
		return err
	}
	idx, err := vuln.Load(cfg.Vulns.Dir)
	if err != nil {
		return err
	}
	if len(idx.Ecosystems) == 0 {
		log.p("vulnerabilità: database locale vuoto, va aggiornato (netdesk vulns update)")
		return nil
	}
	cs, err := st.CheckVulns(ctx, idx, "scansione")
	if err != nil {
		return err
	}
	log.p("%s", DescribeCheck(cs))
	return nil
}

// DescribeCheck riassume un controllo delle vulnerabilità.
func DescribeCheck(cs *store.VulnCheckStats) string {
	s := fmt.Sprintf("controllo: %d asset, %d pacchetti, %d vulnerabilità (%d con correzione): critiche %d, alte %d, medie %d, basse %d, non valutate %d, trascurabili %d",
		cs.Assets, cs.Packages, cs.Matches, cs.Fixable, cs.BySeverity[vuln.SevCritical], cs.BySeverity[vuln.SevHigh],
		cs.BySeverity[vuln.SevMedium], cs.BySeverity[vuln.SevLow], cs.BySeverity[vuln.SevUnknown], cs.BySeverity[vuln.SevNegligible])
	if len(cs.MissingDB) > 0 {
		s += fmt.Sprintf("\n  attenzione: database assente per %s (netdesk vulns update)", strings.Join(cs.MissingDB, ", "))
	}
	return s
}

// UpdateVulnDB scarica (o importa da un mirror) il database OSV.
func UpdateVulnDB(ctx context.Context, cfg *config.Config, st *store.Store, from string, log Logf) error {
	t0 := time.Now()
	idx, ecos, err := vulnops.Update(ctx, st, cfg.Vulns, from, func(f string, a ...any) { log.p("  "+f, a...) })
	if err != nil {
		return err
	}
	for _, e := range ecos {
		ei := idx.Ecosystems[e.Key]
		log.p("%s: %d voci, %d pacchetti", e.Key, ei.Entries, len(ei.Packages))
	}
	log.p("database aggiornato in %s (%s)", time.Since(t0).Round(time.Second), cfg.Vulns.Dir)
	return nil
}
