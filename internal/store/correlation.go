package store

// Correlazione fra asset già registrati: lo stesso oggetto visto da due
// sorgenti con riferimenti diversi (es. uno switch letto via Arista eAPI e via
// SNMP, una VM migrata da vSphere a Proxmox). Sopra la soglia "merge" gli asset
// si uniscono da soli; fra "candidate" e "merge" diventano una proposta
// (finding duplicate_candidate) da decidere a mano: unire o "sono distinti".
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"database/sql"
	"sort"
	"strings"
	"time"

	"netdesk/internal/correlate"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

// RuleDuplicate è la regola dei possibili doppioni.
const RuleDuplicate = "duplicate_candidate"

// maxKeyShare: una chiave condivisa da più asset di così non identifica nulla
// (MAC di un bridge, nome generico) e non viene usata per correlare.
const maxKeyShare = 8

// ignoredMAC dice se un MAC non identifica una macchina: nulli, broadcast,
// multicast, indirizzi virtuali VRRP e HSRP condivisi fra router.
func ignoredMAC(m string) bool {
	m = strings.ToLower(m)
	if len(m) != 17 {
		return true
	}
	switch {
	case m == "00:00:00:00:00:00", m == "ff:ff:ff:ff:ff:ff":
		return true
	case strings.HasPrefix(m, "00:00:5e:00:01:"), strings.HasPrefix(m, "00:00:5e:00:02:"): // VRRP v4/v6
		return true
	case strings.HasPrefix(m, "00:00:0c:07:ac:"), strings.HasPrefix(m, "00:00:0c:9f:f"): // HSRP v1/v2
		return true
	}
	// Bit di multicast nel primo ottetto.
	var b byte
	for _, c := range m[:2] {
		b <<= 4
		switch {
		case c >= '0' && c <= '9':
			b |= byte(c - '0')
		case c >= 'a' && c <= 'f':
			b |= byte(c-'a') + 10
		}
	}
	return b&1 == 1
}

type corrAsset struct {
	id, kind, status, name, hostedOn string
	firstSeen                        time.Time
	refs                             []string
	ident                            correlate.Identity
}

// sourceOf è la sorgente di un riferimento: "proxmox:pve" per
// "proxmox:pve/qemu/100", "nmap" per "nmap:10.0.0.1".
func sourceOf(ref string) string {
	if i := strings.IndexByte(ref, '/'); i > 0 {
		return ref[:i]
	}
	if i := strings.IndexByte(ref, ':'); i > 0 {
		return ref[:i]
	}
	return ref
}

type dupPair struct {
	a, b    *corrAsset
	score   float64
	matched []string
}

// correlateAssets unisce i doppioni certi e restituisce quelli da decidere.
func (s *Store) correlateAssets(ctx context.Context, tx *sql.Tx, t correlate.Thresholds, now time.Time, st *ReconcileStats) ([]dupPair, error) {
	assets := map[string]*corrAsset{}
	rows, err := tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, kind, status, display_name, COALESCE(`+textCol(s.D, "hosted_on")+`, ''),
		COALESCE(`+textCol(s.D, "vm_uuid")+`, ''), COALESCE(`+textCol(s.D, "bios_uuid")+`, ''), COALESCE(serial, ''), first_seen
		FROM asset WHERE status <> ?`), model.StatusRetired)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		a := &corrAsset{}
		var first any
		if err := rows.Scan(&a.id, &a.kind, &a.status, &a.name, &a.hostedOn, &a.ident.VMUUID, &a.ident.BIOSUUID, &a.ident.Serial, &first); err != nil {
			rows.Close()
			return nil, err
		}
		a.firstSeen, _ = ScanTime(first)
		if strings.Contains(strings.Trim(a.name, "."), ".") {
			a.ident.FQDNs = append(a.ident.FQDNs, strings.ToLower(strings.TrimSuffix(a.name, ".")))
		}
		assets[a.id] = a
	}
	rows.Close()
	if len(assets) < 2 {
		return nil, rows.Err()
	}
	rows, err = tx.QueryContext(ctx, `SELECT `+textCol(s.D, "asset_id")+`, ref FROM asset_ref`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, ref string
		if err := rows.Scan(&id, &ref); err != nil {
			rows.Close()
			return nil, err
		}
		if a := assets[id]; a != nil {
			a.refs = append(a.refs, ref)
		}
	}
	rows.Close()
	rows, err = tx.QueryContext(ctx, `SELECT `+textCol(s.D, "asset_id")+`, `+textCol(s.D, "mac")+` FROM interface WHERE mac IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, mac string
		if err := rows.Scan(&id, &mac); err != nil {
			rows.Close()
			return nil, err
		}
		mac = strings.ToLower(mac)
		if a := assets[id]; a != nil && !ignoredMAC(mac) {
			a.ident.MACs = append(a.ident.MACs, mac)
		}
	}
	rows.Close()
	// Nomi DNS: un record diretto verso un indirizzo dell'asset.
	ips, err := s.loadIPs(ctx, tx)
	if err != nil {
		return nil, err
	}
	addrOwner := map[string][]string{}
	for _, r := range ips {
		if r.addr.Scope == ipaddr.ScopeLinkLocal || r.addr.Scope == ipaddr.ScopeLoopback {
			continue
		}
		addrOwner[r.addr.String()] = append(addrOwner[r.addr.String()], r.assetID)
	}
	recs, err := s.loadDNS(ctx, tx)
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		if r.Type != "A" && r.Type != "AAAA" {
			continue
		}
		owners := addrOwner[r.Value]
		if len(owners) != 1 { // indirizzo condiviso o di nessuno: il nome non dice di chi è
			continue
		}
		if a := assets[owners[0]]; a != nil {
			a.ident.FQDNs = append(a.ident.FQDNs, strings.ToLower(strings.TrimSuffix(r.Name, ".")))
		}
	}

	// Blocchi: solo gli asset che condividono almeno una chiave si confrontano.
	keys := map[string][]string{}
	for id, a := range assets {
		add := func(k string) { keys[k] = appendUnique(keys[k], id) }
		if a.ident.VMUUID != "" {
			add("vm:" + strings.ToLower(a.ident.VMUUID))
		}
		if a.ident.BIOSUUID != "" {
			add("bios:" + strings.ToLower(a.ident.BIOSUUID))
		}
		if a.ident.Serial != "" {
			add("serial:" + strings.ToLower(a.ident.Serial))
		}
		for _, m := range a.ident.MACs {
			add("mac:" + m)
		}
		for _, n := range a.ident.FQDNs {
			add("fqdn:" + n)
		}
	}
	distinct, err := s.distinctPairs(ctx, tx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var pairs []dupPair
	for _, ids := range keys {
		if len(ids) < 2 || len(ids) > maxKeyShare {
			continue
		}
		sort.Strings(ids)
		for i := 0; i < len(ids); i++ {
			for j := i + 1; j < len(ids); j++ {
				k := ids[i] + "," + ids[j]
				if seen[k] {
					continue
				}
				seen[k] = true
				a, b := assets[ids[i]], assets[ids[j]]
				if a.hostedOn == b.id || b.hostedOn == a.id {
					continue // una VM e il suo hypervisor
				}
				if isDistinct(distinct, a.refs, b.refs) {
					continue
				}
				r := correlate.Compare(a.ident, b.ident, t)
				if r.Decision == correlate.NoLink {
					continue
				}
				pairs = append(pairs, dupPair{a: a, b: b, score: r.Score, matched: r.Matched})
			}
		}
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		if pairs[i].score != pairs[j].score {
			return pairs[i].score > pairs[j].score
		}
		return pairs[i].a.id+pairs[i].b.id < pairs[j].a.id+pairs[j].b.id
	})

	// Unioni automatiche, con le catene risolte (a→b, b→c diventa a→c).
	into := map[string]string{}
	find := func(id string) string {
		for into[id] != "" {
			id = into[id]
		}
		return id
	}
	var proposals []dupPair
	for _, p := range pairs {
		a, b := assets[find(p.a.id)], assets[find(p.b.id)]
		if a.id == b.id {
			continue
		}
		auto := p.score >= t.Merge && !t.ManualOnly && !sameSource(a.refs, b.refs) &&
			!isDistinct(distinct, a.refs, b.refs) && a.hostedOn != b.id && b.hostedOn != a.id
		if !auto {
			if p.score >= t.Candidate {
				proposals = append(proposals, dupPair{a: a, b: b, score: p.score, matched: p.matched})
			}
			continue
		}
		src, dst := mergeOrder(a, b)
		if err := s.mergeTx(ctx, tx, src.id, dst.id, now); err != nil {
			if IsInvalid(err) {
				continue
			}
			return nil, err
		}
		req := map[string]any{"source": src.id, "into": dst.id, "score": p.score, "matched": p.matched}
		if err := s.logAction(ctx, tx, "riconciliazione", ActAssetAutoMerge, "asset:"+dst.id, req, "ok"); err != nil {
			return nil, err
		}
		into[src.id] = dst.id
		dst.refs = append(dst.refs, src.refs...)
		if dst.status == string(model.StatusProvisional) && src.status != string(model.StatusProvisional) {
			dst.status = src.status
		}
		st.Merged++
	}
	// Le proposte che coinvolgevano un asset unito nel frattempo si ricalcolano
	// al giro successivo: qui si tengono solo quelle ancora fra due asset vivi.
	var out []dupPair
	for _, p := range proposals {
		if into[p.a.id] == "" && into[p.b.id] == "" {
			out = append(out, p)
		}
	}
	return out, nil
}

// mergeOrder sceglie chi sopravvive: chi non è provvisorio, poi chi ha più
// riferimenti, poi il più vecchio.
func mergeOrder(a, b *corrAsset) (src, dst *corrAsset) {
	score := func(x *corrAsset) [3]int {
		p := 1
		if x.status == string(model.StatusProvisional) {
			p = 0
		}
		return [3]int{p, len(x.refs), 0}
	}
	sa, sb := score(a), score(b)
	switch {
	case sa[0] != sb[0]:
		if sa[0] > sb[0] {
			return b, a
		}
		return a, b
	case sa[1] != sb[1]:
		if sa[1] > sb[1] {
			return b, a
		}
		return a, b
	case !a.firstSeen.Equal(b.firstSeen):
		if a.firstSeen.Before(b.firstSeen) {
			return b, a
		}
		return a, b
	}
	if a.id < b.id {
		return b, a
	}
	return a, b
}

// sameSource dice se i due asset hanno riferimenti della stessa sorgente:
// due oggetti dello stesso inventario sono per definizione distinti, quindi
// al massimo si propongono.
func sameSource(a, b []string) bool {
	set := map[string]bool{}
	for _, r := range a {
		set[sourceOf(r)] = true
	}
	for _, r := range b {
		if set[sourceOf(r)] {
			return true
		}
	}
	return false
}

func (s *Store) distinctPairs(ctx context.Context, tx *sql.Tx) (map[[2]string]bool, error) {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT left_ref, right_ref FROM correlation_override WHERE decision = ?`), "distinct")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[[2]string]bool{}
	for rows.Next() {
		var l, r string
		if err := rows.Scan(&l, &r); err != nil {
			return nil, err
		}
		out[[2]string{l, r}] = true
	}
	return out, rows.Err()
}

func isDistinct(d map[[2]string]bool, a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x > y {
				if d[[2]string{y, x}] {
					return true
				}
			} else if d[[2]string{x, y}] {
				return true
			}
		}
	}
	return false
}
