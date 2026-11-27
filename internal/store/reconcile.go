// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

// Regole di riconciliazione.
const (
	RuleProvisional = "provisional_asset"         // IP visto solo in scansione
	RuleDNSOrphan   = "dns_orphan"                // A/AAAA verso un IP che nessun asset ha
	RuleNoDNS       = "no_dns"                    // asset con IP ma senza record A/AAAA
	RulePTRMismatch = "ptr_mismatch"              // PTR che non corrisponde al record diretto
	RuleStale       = "stale_asset"               // asset non più visto da nessuna sorgente
	RuleDirNotSeen  = "directory_not_seen"        // host attivo in directory mai visto in rete
	RuleDirDisabled = "directory_disabled_active" // account disabilitato ma asset attivo in rete
	RuleNativeVLAN  = "native_vlan_mismatch"      // VLAN non taggata diversa ai due capi di un collegamento
	RuleTrunkVLANs  = "trunk_vlan_mismatch"       // VLAN taggate diverse ai due capi di un trunk
	RuleVNIMissing  = "vxlan_vni_missing"         // VNI inviato a un VTEP che non lo ha configurato
	RuleMLAGDomain  = "mlag_domain_mismatch"      // i due membri di una coppia MLAG hanno domini diversi

	SeverityInfo    = "info"
	SeverityWarning = "warning"
)

// RuleDescription descrive le regole per i report.
var RuleDescription = map[string]string{
	RuleProvisional: "IP visto solo in scansione, sconosciuto alle altre sorgenti",
	RuleDNSOrphan:   "record DNS che punta a un IP non presente su nessun asset attivo",
	RuleNoDNS:       "asset con indirizzi ma senza record DNS diretto",
	RulePTRMismatch: "record PTR che non corrisponde al record diretto",
	RuleStale:       "asset non più visto da nessuna sorgente",
	RuleDirNotSeen:  "host registrato in directory ma mai visto in rete",
	RuleDirDisabled: "account computer disabilitato in directory ma asset attivo in rete",
	RuleNativeVLAN:  "VLAN non taggata (access o nativa) diversa ai due capi di un collegamento",
	RuleTrunkVLANs:  "VLAN taggate diverse ai due capi di un trunk",
	RuleVNIMissing:  "VNI VXLAN inviato a un VTEP che non lo ha configurato",
	RuleMLAGDomain:  "i membri di una coppia MLAG hanno domini diversi",
	RuleDuplicate:   "due asset che potrebbero essere la stessa macchina (da unire o marcare distinti)",
	RuleVulnerable:  "pacchetto installato con vulnerabilità note (CVE) corrette dalla distribuzione",
}

// ReconcileStats riassume una riconciliazione.
type ReconcileStats struct {
	Opened  int `json:"opened"`
	Closed  int `json:"closed"`
	Open    int `json:"open"`
	Retired int `json:"retired"` // provvisori assorbiti da asset noti
	Stale   int `json:"stale"`
	Linked  int `json:"directory_linked"` // oggetti di directory collegati a un asset in questo giro
	Merged  int `json:"merged"`           // asset uniti in automatico (correlazione)
	// Reopened: vulnerabilità accettate tornate aperte perché ne sono comparse di nuove.
	Reopened int `json:"reopened"`
}

type ipRow struct {
	assetID, kind, status, name string
	addr                        ipaddr.Addr
	lastSeen                    time.Time
}

type wanted struct {
	severity string
	detail   map[string]any
}

// Reconcile confronta asset, indirizzi e DNS e aggiorna i finding: apre quelli
// nuovi, chiude quelli risolti. Gli asset non visti da staleDays giorni passano
// a "stale"; i provvisori il cui indirizzo è ora noto vengono ritirati.
func (s *Store) Reconcile(ctx context.Context, staleDays int) (*ReconcileStats, error) {
	if staleDays < 1 {
		return nil, fmt.Errorf("stale_days non valido: %d", staleDays)
	}
	now := time.Now().UTC()
	cut := now.AddDate(0, 0, -staleDays)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	st := &ReconcileStats{}

	// 1. Asset non più visti.
	res, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET status = ? WHERE status = ? AND last_seen < ?`),
		model.StatusStale, model.StatusActive, s.D.TimeArg(cut))
	if err != nil {
		return nil, err
	}
	n, _ := res.RowsAffected()
	st.Stale = int(n)

	// 1b. Correlazione: unione dei doppioni certi, proposte per gli altri.
	dupPairs, err := s.correlateAssets(ctx, tx, s.thresholds(), now, st)
	if err != nil {
		return nil, err
	}

	ips, err := s.loadIPs(ctx, tx)
	if err != nil {
		return nil, err
	}

	// 2. Provvisori assorbiti: stesso indirizzo (non link-local) su un asset noto e vivo.
	known := map[string]string{} // indirizzo -> asset noto
	for _, r := range ips {
		if r.status == string(model.StatusActive) && r.addr.Scope != ipaddr.ScopeLinkLocal {
			known[r.addr.String()] = r.assetID
		}
	}
	retired := map[string]bool{}
	for _, r := range ips {
		if r.status != string(model.StatusProvisional) || retired[r.assetID] {
			continue
		}
		if owner, ok := known[r.addr.String()]; ok {
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET status = ? WHERE id = ?`), model.StatusRetired, r.assetID); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO change_log (entity, entity_id, field, old_value, new_value, changed_at)
				VALUES (?,?,?,?,?,?)`), "asset", r.assetID, "status", "provisional", "retired: stesso indirizzo di "+owner,
				s.D.TimeArg(now)); err != nil {
				return nil, err
			}
			retired[r.assetID] = true
			st.Retired++
		}
	}

	recs, err := s.loadDNS(ctx, tx)
	if err != nil {
		return nil, err
	}

	// 3. Collegamento degli oggetti di directory agli asset.
	dirs, err := s.linkDirectory(ctx, tx, known, recs, st)
	if err != nil {
		return nil, err
	}

	// 4. Stato desiderato dei finding.
	want := map[string]wanted{} // rule|subject
	add := func(rule, subject, sev string, detail map[string]any) {
		want[rule+"|"+subject] = wanted{sev, detail}
	}

	live := map[string][]ipRow{} // indirizzo -> righe di asset attivi visti di recente
	byAsset := map[string][]ipRow{}
	for _, r := range ips {
		if retired[r.assetID] {
			continue
		}
		if r.status == string(model.StatusProvisional) {
			add(RuleProvisional, "asset:"+r.assetID, SeverityWarning, map[string]any{"address": r.addr.String(), "name": r.name})
		}
		if r.status == string(model.StatusActive) || r.status == string(model.StatusProvisional) {
			if !r.lastSeen.Before(cut) {
				live[r.addr.String()] = append(live[r.addr.String()], r)
			}
			byAsset[r.assetID] = append(byAsset[r.assetID], r)
		}
	}

	forward := map[string][]string{} // nome -> indirizzi
	pointed := map[string]bool{}     // indirizzi con un record diretto
	for _, r := range recs {
		if r.Type == "A" || r.Type == "AAAA" {
			forward[r.Name] = append(forward[r.Name], r.Value)
			pointed[r.Value] = true
			if len(live[r.Value]) == 0 {
				add(RuleDNSOrphan, fmt.Sprintf("dns:%s %s %s", r.Name, r.Type, r.Value), SeverityWarning,
					map[string]any{"name": r.Name, "type": r.Type, "value": r.Value, "zone": r.Zone, "server": r.Server})
			}
		}
	}
	for _, r := range recs {
		if r.Type != "PTR" {
			continue
		}
		ip, ok := collector.PTRToIP(r.Name)
		if !ok {
			continue
		}
		addrs, has := forward[r.Value]
		if !has {
			// Il nome non è in nessuna zona trasferita: non si può giudicare.
			continue
		}
		match := false
		for _, a := range addrs {
			if a == ip.String() {
				match = true
			}
		}
		if !match {
			add(RulePTRMismatch, fmt.Sprintf("dns:%s PTR %s", r.Name, r.Value), SeverityWarning,
				map[string]any{"address": ip.String(), "ptr": r.Value, "forward": addrs})
		}
	}
	if len(recs) > 0 { // senza zone DNS ogni asset risulterebbe senza nome
		for id, rows := range byAsset {
			if rows[0].status != string(model.StatusActive) {
				continue
			}
			var candidates []string
			hasName := false
			for _, r := range rows {
				if r.addr.Scope == ipaddr.ScopeLinkLocal || r.addr.Scope == ipaddr.ScopeLoopback {
					continue
				}
				candidates = append(candidates, r.addr.String())
				if pointed[r.addr.String()] {
					hasName = true
				}
			}
			if len(candidates) > 0 && !hasName {
				sort.Strings(candidates)
				add(RuleNoDNS, "asset:"+id, SeverityInfo, map[string]any{"name": rows[0].name, "addresses": candidates})
			}
		}
	}
	// Directory.
	activeAsset := map[string]bool{}
	for _, r := range ips {
		if r.status == string(model.StatusActive) {
			activeAsset[r.assetID] = true
		}
	}
	for _, o := range dirs {
		subj := "dir:" + o.dirName + ":" + o.dn
		switch {
		case o.assetID == "" && (o.enabled == nil || *o.enabled):
			add(RuleDirNotSeen, subj, SeverityInfo, map[string]any{"name": o.fqdn, "dn": o.dn, "directory": o.dirName})
		case o.assetID != "" && o.enabled != nil && !*o.enabled && activeAsset[o.assetID]:
			add(RuleDirDisabled, subj, SeverityWarning, map[string]any{"name": o.fqdn, "dn": o.dn, "asset": o.assetID})
		}
	}
	// Possibili doppioni.
	for _, p := range dupPairs {
		add(RuleDuplicate, "pair:"+pairKey(p.a.id, p.b.id), SeverityWarning, map[string]any{
			"name": p.a.name + " ↔ " + p.b.name, "a": p.a.id, "b": p.b.id, "name_a": p.a.name, "name_b": p.b.name,
			"score": p.score, "matched": p.matched,
		})
	}
	// Coerenza L2: VLAN ai capi dei collegamenti, VNI tra VTEP, domini MLAG.
	if err := s.l2Findings(ctx, tx, known, add); err != nil {
		return nil, err
	}
	// Asset stale.
	rows, err := s.queryRows(ctx, tx, s.q(`SELECT id, display_name, last_seen FROM asset WHERE status = ?`), model.StatusStale)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name string
		var last any
		if err := rows.Scan(&id, &name, &last); err != nil {
			rows.Close()
			return nil, err
		}
		t, _ := ScanTime(last)
		add(RuleStale, "asset:"+id, SeverityInfo, map[string]any{"name": name, "last_seen": t})
	}
	rows.Close()

	// 4b. Vulnerabilità dei pacchetti.
	if err := s.vulnFindings(ctx, tx, add); err != nil {
		return nil, err
	}

	// 5. Confronto con i finding aperti.
	open := map[string]string{} // rule|subject -> id
	var dups []string
	rows, err = s.queryRows(ctx, tx, `SELECT id, rule, subject_ref FROM finding WHERE closed_at IS NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, rule, subj string
		if err := rows.Scan(&id, &rule, &subj); err != nil {
			rows.Close()
			return nil, err
		}
		if _, dup := open[rule+"|"+subj]; dup {
			dups = append(dups, id) // ne resta aperto uno solo
			continue
		}
		open[rule+"|"+subj] = id
	}
	rows.Close()
	for _, id := range dups {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE finding SET closed_at = ? WHERE id = ?`), s.D.TimeArg(now), id); err != nil {
			return nil, err
		}
	}
	if st.Reopened, err = s.reopenAccepted(ctx, tx, want, open, now); err != nil {
		return nil, err
	}
	for key, w := range want {
		if _, ok := open[key]; ok {
			b, _ := json.Marshal(w.detail)
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE finding SET detail = ?, severity = ? WHERE id = ?`), string(b), w.severity, open[key]); err != nil {
				return nil, err
			}
			continue
		}
		rule, subj, _ := strings.Cut(key, "|")
		b, _ := json.Marshal(w.detail)
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO finding (id, rule, severity, subject_ref, detail, opened_at) VALUES (?,?,?,?,?,?)`),
			NewID(), rule, w.severity, subj, string(b), s.D.TimeArg(now)); err != nil {
			return nil, err
		}
		st.Opened++
	}
	for key, id := range open {
		if _, ok := want[key]; ok {
			continue
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE finding SET closed_at = ? WHERE id = ?`), s.D.TimeArg(now), id); err != nil {
			return nil, err
		}
		st.Closed++
	}
	st.Open = len(want)
	return st, tx.Commit()
}

// linkDirectory collega ogni oggetto di directory all'asset corrispondente,
// in ordine di affidabilità: MAC, IP dichiarato, FQDN risolto dal DNS,
// FQDN o nome breve uguale al nome dell'asset (solo se univoco). Se l'asset
// non ha un sistema operativo, prende quello della directory.
func (s *Store) linkDirectory(ctx context.Context, tx execer, known map[string]string, recs []collector.FoundDNSRecord, st *ReconcileStats) ([]dirObj, error) {
	objs, err := s.loadDirObjects(ctx, tx)
	if err != nil || len(objs) == 0 {
		return objs, err
	}
	macOwner := map[string]string{}
	names := map[string][]string{}
	rows, err := s.queryRows(ctx, tx, s.q(`SELECT `+textCol(s.D, "a.id")+`, a.display_name, COALESCE(`+textCol(s.D, "i.mac")+`, '') FROM asset a
		LEFT JOIN interface i ON i.asset_id = a.id WHERE a.status IN (?, ?)`), model.StatusActive, model.StatusStale)
	if err != nil {
		return nil, err
	}
	seenName := map[string]bool{}
	for rows.Next() {
		var id, name, mac string
		if err := rows.Scan(&id, &name, &mac); err != nil {
			rows.Close()
			return nil, err
		}
		if mac != "" {
			macOwner[strings.ToLower(mac)] = id
		}
		if !seenName[id] {
			seenName[id] = true
			n := strings.ToLower(strings.TrimSuffix(name, "."))
			names[n] = append(names[n], id)
		}
	}
	rows.Close()
	forward := map[string][]string{}
	for _, r := range recs {
		if r.Type == "A" || r.Type == "AAAA" {
			forward[r.Name] = append(forward[r.Name], r.Value)
		}
	}
	unique := func(n string) string {
		if ids := names[n]; len(ids) == 1 {
			return ids[0]
		}
		return ""
	}
	for i := range objs {
		o := &objs[i]
		match := ""
		for _, m := range o.payload.MACs {
			if match = macOwner[strings.ToLower(m)]; match != "" {
				break
			}
		}
		if match == "" {
			for _, ip := range o.payload.IPs {
				if a, _, err := ipaddr.Parse(ip); err == nil {
					if match = known[a.String()]; match != "" {
						break
					}
				}
			}
		}
		if match == "" && o.fqdn != "" {
			for _, ip := range forward[o.fqdn] {
				if match = known[ip]; match != "" {
					break
				}
			}
		}
		if match == "" && o.fqdn != "" {
			if match = unique(o.fqdn); match == "" {
				short, _, _ := strings.Cut(o.fqdn, ".")
				match = unique(short)
			}
		}
		if match == o.assetID {
			continue
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE directory_object SET asset_id = ? WHERE id = ?`), nullStr(match), o.id); err != nil {
			return nil, err
		}
		if match != "" {
			st.Linked++
			if o.os != "" {
				if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET os_name = ? WHERE id = ? AND os_name IS NULL`), o.os, match); err != nil {
					return nil, err
				}
			}
		}
		o.assetID = match
	}
	return objs, nil
}

func (s *Store) loadIPs(ctx context.Context, tx execer) ([]ipRow, error) {
	rows, err := s.queryRows(ctx, tx, `SELECT a.id, a.kind, a.status, a.display_name, `+s.D.AddrSelect("ip.address")+`, ip.last_seen
		FROM ip_address ip JOIN interface i ON i.id = ip.interface_id JOIN asset a ON a.id = i.asset_id
		WHERE a.status <> 'retired'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ipRow
	for rows.Next() {
		var r ipRow
		var addr, last any
		if err := rows.Scan(&r.assetID, &r.kind, &r.status, &r.name, &addr, &last); err != nil {
			return nil, err
		}
		if r.addr, err = s.D.ScanAddr(addr); err != nil {
			return nil, err
		}
		if r.lastSeen, err = ScanTime(last); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) loadDNS(ctx context.Context, tx execer) ([]collector.FoundDNSRecord, error) {
	rows, err := s.queryRows(ctx, tx, `SELECT server, zone, name, type, value FROM dns_record`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []collector.FoundDNSRecord
	for rows.Next() {
		var r collector.FoundDNSRecord
		if err := rows.Scan(&r.Server, &r.Zone, &r.Name, &r.Type, &r.Value); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FindingRow è un finding con il nome dell'asset, per i report.
type FindingRow struct {
	ID          string          `json:"id"`
	Rule        string          `json:"rule"`
	Description string          `json:"description"`
	Severity    string          `json:"severity"`
	Subject     string          `json:"subject"`
	Detail      json.RawMessage `json:"detail,omitempty"`
	OpenedAt    time.Time       `json:"opened_at"`
	ClosedAt    *time.Time      `json:"closed_at,omitempty"`
	// Accettazione del rischio.
	Accepted bool       `json:"accepted,omitempty"` // accettata e non scaduta
	AckAt    *time.Time `json:"ack_at,omitempty"`
	AckBy    string     `json:"ack_by,omitempty"`
	AckNote  string     `json:"ack_note,omitempty"`
	AckUntil *time.Time `json:"ack_until,omitempty"`
}

// Stati per FindingFilter.
const (
	FindingsOpen     = "open"     // aperte e non accettate (predefinito)
	FindingsAccepted = "accepted" // aperte ma accettate
	FindingsActive   = "active"   // aperte, accettate o no
	FindingsClosed   = "closed"
	FindingsAll      = "all"
)

// FindingFilter seleziona le incongruenze.
type FindingFilter struct {
	State string `json:"state,omitempty"`
	Rule  string `json:"rule,omitempty"`
}

// ValidFindingState dice se lo stato è uno di quelli previsti ("" = aperte).
func ValidFindingState(st string) bool {
	switch st {
	case "", FindingsOpen, FindingsAccepted, FindingsActive, FindingsClosed, FindingsAll:
		return true
	}
	return false
}

// ListFindings elenca le incongruenze secondo il filtro.
func (s *Store) ListFindings(ctx context.Context, flt FindingFilter) ([]FindingRow, error) {
	now := time.Now().UTC()
	q := `SELECT id, rule, severity, subject_ref, detail, opened_at, closed_at, ack_at, ack_by, ack_note, ack_until FROM finding`
	var where []string
	var args []any
	switch flt.State {
	case "", FindingsOpen:
		where, args = append(where, openFindingSQL), append(args, s.D.TimeArg(now))
	case FindingsAccepted:
		where, args = append(where, acceptedFindingSQL), append(args, s.D.TimeArg(now))
	case FindingsActive:
		where = append(where, "closed_at IS NULL")
	case FindingsClosed:
		where = append(where, "closed_at IS NOT NULL")
	case FindingsAll:
	default:
		return nil, invalid("stato %q non valido", flt.State)
	}
	rule := flt.Rule
	if rule != "" {
		where = append(where, "rule = ?")
		args = append(args, rule)
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY severity DESC, rule, subject_ref"
	rows, err := s.DB.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingRow
	for rows.Next() {
		var f FindingRow
		var detail, ackBy, ackNote sql.NullString
		var opened, closed, ackAt, ackUntil any
		if err := rows.Scan(&f.ID, &f.Rule, &f.Severity, &f.Subject, &detail, &opened, &closed, &ackAt, &ackBy, &ackNote, &ackUntil); err != nil {
			return nil, err
		}
		if detail.Valid && detail.String != "" {
			f.Detail = json.RawMessage(detail.String)
		}
		f.Description = RuleDescription[f.Rule]
		if f.OpenedAt, err = ScanTime(opened); err != nil {
			return nil, err
		}
		if closed != nil {
			t, err := ScanTime(closed)
			if err != nil {
				return nil, err
			}
			f.ClosedAt = &t
		}
		if ackAt != nil {
			if t, err := ScanTime(ackAt); err == nil {
				f.AckAt = &t
			}
			f.AckBy, f.AckNote = ackBy.String, ackNote.String
			if ackUntil != nil {
				if t, err := ScanTime(ackUntil); err == nil {
					f.AckUntil = &t
				}
			}
			f.Accepted = f.ClosedAt == nil && (f.AckUntil == nil || f.AckUntil.After(now))
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

type portVLANs struct {
	untagged int
	tagged   map[int]bool
}

// l2Findings controlla la coerenza di VLAN, VXLAN e MLAG.
func (s *Store) l2Findings(ctx context.Context, tx execer, known map[string]string, add func(rule, subject, sev string, detail map[string]any)) error {
	// VLAN per interfaccia.
	vl := map[string]*portVLANs{}
	rows, err := s.queryRows(ctx, tx, `SELECT `+textCol(s.D, "interface_id")+`, vlan_id, mode FROM interface_vlan`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, mode string
		var v int
		if err := rows.Scan(&id, &v, &mode); err != nil {
			rows.Close()
			return err
		}
		p := vl[id]
		if p == nil {
			p = &portVLANs{tagged: map[int]bool{}}
			vl[id] = p
		}
		if mode == "tagged" {
			p.tagged[v] = true
		} else {
			p.untagged = v
		}
	}
	rows.Close()

	// Collegamenti LLDP/CDP: ogni coppia di porte una volta sola.
	rows, err = s.queryRows(ctx, tx, `SELECT `+textCol(s.D, "l.local_interface_id")+`, `+textCol(s.D, "l.remote_interface_id")+`,
		la.display_name, COALESCE(li.name, ''), ra.display_name, COALESCE(ri.name, '')
		FROM link_l2 l JOIN interface li ON li.id = l.local_interface_id JOIN asset la ON la.id = li.asset_id
		JOIN interface ri ON ri.id = l.remote_interface_id JOIN asset ra ON ra.id = ri.asset_id
		WHERE l.method IN ('lldp', 'cdp')`)
	if err != nil {
		return err
	}
	done := map[string]bool{}
	for rows.Next() {
		var a, b, an, ap, bn, bp string
		if err := rows.Scan(&a, &b, &an, &ap, &bn, &bp); err != nil {
			rows.Close()
			return err
		}
		if b < a {
			a, b, an, ap, bn, bp = b, a, bn, bp, an, ap
		}
		key := a + "|" + b
		if done[key] {
			continue
		}
		done[key] = true
		pa, pb := vl[a], vl[b]
		if pa == nil || pb == nil {
			continue // VLAN non note su uno dei due capi (porta routed, sorgente senza VLAN)
		}
		subj := fmt.Sprintf("link:%s %s <-> %s %s", an, ap, bn, bp)
		if pa.untagged != pb.untagged {
			add(RuleNativeVLAN, subj, SeverityWarning, map[string]any{"name": an + " " + ap, "value": pa.untagged,
				"peer": bn + " " + bp, "peer_value": pb.untagged})
		}
		if len(pa.tagged) > 0 || len(pb.tagged) > 0 {
			onlyA, onlyB := diffVLANs(pa.tagged, pb.tagged), diffVLANs(pb.tagged, pa.tagged)
			if len(onlyA)+len(onlyB) > 0 {
				add(RuleTrunkVLANs, subj, SeverityInfo, map[string]any{"name": an + " " + ap, "only_here": vlanList(onlyA),
					"peer": bn + " " + bp, "only_peer": vlanList(onlyB)})
			}
		}
	}
	rows.Close()

	// VXLAN: un VTEP che invia un VNI L2 a un VTEP noto che non lo ha.
	type vniRow struct {
		asset, name, vrf string
		vni, vlan        int
		remotes          []string
	}
	var vnis []vniRow
	vtepOwner := map[string]string{}
	vnisOf := map[string]map[int]bool{}
	names := map[string]string{}
	rows, err = s.queryRows(ctx, tx, `SELECT `+textCol(s.D, "x.asset_id")+`, a.display_name, x.vni, COALESCE(x.vlan_id, 0),
		COALESCE(x.vrf, ''), COALESCE(x.source_ip, ''), COALESCE(x.remote_vteps, '') FROM vxlan_vni x JOIN asset a ON a.id = x.asset_id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var r vniRow
		var src, remotes string
		if err := rows.Scan(&r.asset, &r.name, &r.vni, &r.vlan, &r.vrf, &src, &remotes); err != nil {
			rows.Close()
			return err
		}
		json.Unmarshal([]byte(remotes), &r.remotes)
		if src != "" {
			vtepOwner[src] = r.asset
		}
		if vnisOf[r.asset] == nil {
			vnisOf[r.asset] = map[int]bool{}
		}
		vnisOf[r.asset][r.vni] = true
		names[r.asset] = r.name
		vnis = append(vnis, r)
	}
	rows.Close()
	for _, r := range vnis {
		if r.vrf != "" {
			continue // VNI L3 (EVPN): la lista dei VTEP non è per VNI
		}
		for _, remote := range r.remotes {
			owner := vtepOwner[remote]
			if owner == "" || owner == r.asset || vnisOf[owner][r.vni] {
				continue
			}
			add(RuleVNIMissing, fmt.Sprintf("vni:%d:%s", r.vni, names[owner]), SeverityWarning, map[string]any{
				"value": r.vni, "vlan": r.vlan, "name": names[owner], "peer": r.name, "address": remote})
		}
	}

	// MLAG: il peer (per indirizzo) deve avere lo stesso dominio.
	type mlagRow struct{ asset, name, domain, peer string }
	var mlags []mlagRow
	domainOf := map[string]string{}
	rows, err = s.queryRows(ctx, tx, `SELECT `+textCol(s.D, "m.asset_id")+`, a.display_name, m.domain_id, COALESCE(m.peer_address, '')
		FROM mlag m JOIN asset a ON a.id = m.asset_id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var m mlagRow
		if err := rows.Scan(&m.asset, &m.name, &m.domain, &m.peer); err != nil {
			rows.Close()
			return err
		}
		domainOf[m.asset] = m.domain
		mlags = append(mlags, m)
	}
	rows.Close()
	for _, m := range mlags {
		peer := known[m.peer]
		if pd, ok := domainOf[peer]; ok && peer != m.asset && pd != m.domain {
			add(RuleMLAGDomain, "mlag:"+m.name, SeverityWarning, map[string]any{"name": m.name, "value": m.domain,
				"peer": m.peer, "peer_value": pd})
		}
	}
	return nil
}

func diffVLANs(a, b map[int]bool) []int {
	var out []int
	for v := range a {
		if !b[v] {
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

// vlanList compatta un elenco di VLAN in intervalli ("10-15,20").
func vlanList(v []int) string {
	var parts []string
	for i := 0; i < len(v); {
		j := i
		for j+1 < len(v) && v[j+1] == v[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, fmt.Sprintf("%d-%d", v[i], v[j]))
		} else {
			parts = append(parts, fmt.Sprint(v[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}
