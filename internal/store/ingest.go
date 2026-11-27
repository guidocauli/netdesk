// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// StartScan registra l'inizio di una raccolta.
func (s *Store) StartScan(ctx context.Context, collectorKind, target, profile string) (*model.Scan, error) {
	sc := &model.Scan{ID: NewID(), Collector: collectorKind, Target: target, Profile: profile,
		StartedAt: time.Now().UTC(), Status: "running"}
	_, err := s.DB.ExecContext(ctx, s.q(`INSERT INTO scan (id, collector, target, profile, started_at, status)
		VALUES (?,?,?,?,?,?)`), sc.ID, sc.Collector, sc.Target, nullStr(sc.Profile), s.D.TimeArg(sc.StartedAt), sc.Status)
	return sc, err
}

// FinishScan chiude una raccolta con stato ok, partial o failed.
func (s *Store) FinishScan(ctx context.Context, sc *model.Scan, status string, stats any) error {
	now := time.Now().UTC()
	sc.FinishedAt, sc.Status = &now, status
	b, _ := json.Marshal(stats)
	_, err := s.DB.ExecContext(ctx, s.q(`UPDATE scan SET finished_at = ?, status = ?, stats = ? WHERE id = ?`),
		s.D.TimeArg(now), status, string(b), sc.ID)
	return err
}

// IngestStats riassume cosa ha cambiato una raccolta.
type IngestStats struct {
	AssetsNew          int `json:"assets_new"`
	AssetsSeen         int `json:"assets_seen"`
	InterfacesNew      int `json:"interfaces_new"`
	IPsNew             int `json:"ips_new"`
	IPsSeen            int `json:"ips_seen"`
	Provisional        int `json:"provisional"`
	Attached           int `json:"attached"`
	ServicesNew        int `json:"services_new"`
	DNSNew             int `json:"dns_new"`
	DNSRemoved         int `json:"dns_removed"`
	NetworksNew        int `json:"networks_new"`
	DirNew             int `json:"directory_new"`
	DirRemoved         int `json:"directory_removed"`
	LinksNew           int `json:"links_new"`
	LinksSeen          int `json:"links_seen"`
	LinksRemoved       int `json:"links_removed"`
	LinksUnresolved    int `json:"links_unresolved"`
	Bindings           int `json:"bindings"`
	IPsRemoved         int `json:"ips_removed"`
	VLANsNew           int `json:"vlans_new"`
	VLANMembersNew     int `json:"vlan_members_new"`
	VLANMembersRemoved int `json:"vlan_members_removed"`
	VNIsNew            int `json:"vnis_new"`
	Changes            int `json:"changes"`
	Packages           int `json:"packages"`         // pacchetti inventariati
	PackagesChanged    int `json:"packages_changed"` // installati, aggiornati o rimossi
}

// Ingest salva il risultato di un collettore: osservazioni grezze, asset,
// interfacce e tutti gli indirizzi. Gli hypervisor vengono salvati per primi
// così le VM possono riferirli con hosted_on.
func (s *Store) Ingest(ctx context.Context, sc *model.Scan, res *collector.Result) (*IngestStats, error) {
	sanitizeStrings(res)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	st := &IngestStats{}
	now := time.Now().UTC()
	refs := map[string]string{}

	// Le reti prima degli indirizzi, così ogni IP trova subito la sua rete.
	for _, fn := range res.Networks {
		created, err := s.ensureNetwork(ctx, tx, &model.Network{CIDR: fn.CIDR, Name: fn.Name, VLANID: fn.VLANID,
			VNI: fn.VNI, Gateway: fn.Gateway, Origin: model.OriginImported})
		if err != nil {
			return nil, fmt.Errorf("rete %s: %w", fn.CIDR, err)
		}
		if created {
			st.NetworksNew++
		}
	}

	ordered := make([]collector.FoundAsset, 0, len(res.Assets))
	for _, fa := range res.Assets {
		if fa.Kind == string(model.KindHypervisor) {
			ordered = append(ordered, fa)
		}
	}
	for _, fa := range res.Assets {
		if fa.Kind != string(model.KindHypervisor) {
			ordered = append(ordered, fa)
		}
	}

	for _, fa := range ordered {
		raw, _ := json.Marshal(fa.Raw)
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO observation (scan_id, collector, target_ref, payload, observed_at)
			VALUES (?,?,?,?,?)`), sc.ID, sc.Collector, fa.Ref, string(raw), s.D.TimeArg(now)); err != nil {
			return nil, err
		}
		if fa.Scanned {
			if err := s.ingestScanned(ctx, tx, sc, fa, now, st); err != nil {
				return nil, err
			}
			continue
		}
		id, isNew, err := s.resolveAsset(ctx, tx, sc, fa, refs[fa.HostRef], now, st)
		if err != nil {
			return nil, err
		}
		refs[fa.Ref] = id
		if isNew {
			st.AssetsNew++
		} else {
			st.AssetsSeen++
		}
		ifIDs := map[string]string{}
		for _, fi := range fa.Interfaces {
			ifID, err := s.resolveInterface(ctx, tx, id, fa.Kind, fi, st)
			if err != nil {
				return nil, err
			}
			if fi.Name != "" {
				ifIDs[fi.Name] = ifID
			}
			if fi.VLANsKnown {
				if err := s.syncInterfaceVLANs(ctx, tx, sc, ifID, fi.VLANs, now, st); err != nil {
					return nil, err
				}
			}
			seenIPs := map[string]bool{}
			for _, ip := range fi.IPs {
				ipID, err := s.resolveIP(ctx, tx, ifID, ip, sc.Collector, now, true, st)
				if err != nil {
					return nil, err
				}
				seenIPs[ipID] = true
			}
			if len(fi.IPs) > 0 {
				if err := s.pruneIPs(ctx, tx, sc, ifID, seenIPs, now, st); err != nil {
					return nil, err
				}
			}
		}
		if err := s.syncAssetL2(ctx, tx, sc, id, fa, ifIDs, now, st); err != nil {
			return nil, err
		}
		if fa.PackagesKnown {
			if err := s.syncPackages(ctx, tx, sc, id, fa, now, st); err != nil {
				return nil, err
			}
		}
	}
	if err := s.syncDNS(ctx, tx, sc, res, now, st); err != nil {
		return nil, err
	}
	if err := s.syncDirectory(ctx, tx, sc, res, now, st); err != nil {
		return nil, err
	}
	if err := s.syncLinks(ctx, tx, sc, res, refs, now, st); err != nil {
		return nil, err
	}
	if err := s.ingestBindings(ctx, tx, sc, res, now, st); err != nil {
		return nil, err
	}
	return st, tx.Commit()
}

func (s *Store) resolveAsset(ctx context.Context, tx execer, sc *model.Scan, fa collector.FoundAsset, hostID string, now time.Time, st *IngestStats) (string, bool, error) {
	var id string
	err := tx.QueryRowContext(ctx, s.q(`SELECT asset_id FROM asset_ref WHERE ref = ?`), fa.Ref).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) && fa.VMUUID != "" {
		err = tx.QueryRowContext(ctx, s.q(`SELECT id FROM asset WHERE vm_uuid = ?`), fa.VMUUID).Scan(&id)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		id = NewID()
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO asset (id, kind, display_name, vm_uuid, os_name, os_version,
			status, hosted_on, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)`),
			id, fa.Kind, fa.Name, nullStr(fa.VMUUID), nullStr(fa.OSName), nullStr(fa.OSVersion),
			model.StatusActive, nullStr(hostID), s.D.TimeArg(now), s.D.TimeArg(now))
		if err != nil {
			return "", false, err
		}
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO asset_ref (ref, asset_id, collector, last_seen) VALUES (?,?,?,?)`),
			fa.Ref, id, sc.Collector, s.D.TimeArg(now))
		return id, true, err
	case err != nil:
		return "", false, err
	}

	// Asset già noto: registra i cambiamenti e aggiorna.
	var oldName, oldOS sql.NullString
	var locked any
	if err := tx.QueryRowContext(ctx, s.q(`SELECT display_name, os_name, name_locked FROM asset WHERE id = ?`), id).Scan(&oldName, &oldOS, &locked); err != nil {
		return "", false, err
	}
	// Un nome scelto a mano non viene sovrascritto dalle scansioni.
	name := fa.Name
	if truthy(locked) || name == "" {
		name = oldName.String
	}
	for _, ch := range []struct{ field, old, new string }{
		{"display_name", oldName.String, name},
		{"os_name", oldOS.String, fa.OSName},
	} {
		if ch.new != "" && ch.new != ch.old {
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO change_log (scan_id, entity, entity_id, field, old_value, new_value, changed_at)
				VALUES (?,?,?,?,?,?,?)`), sc.ID, "asset", id, ch.field, nullStr(ch.old), ch.new, s.D.TimeArg(now)); err != nil {
				return "", false, err
			}
			st.Changes++
		}
	}
	_, err = tx.ExecContext(ctx, s.q(`UPDATE asset SET display_name = ?, os_name = COALESCE(?, os_name),
		os_version = COALESCE(?, os_version), hosted_on = COALESCE(?, hosted_on), status = ?, last_seen = ? WHERE id = ?`),
		name, nullStr(fa.OSName), nullStr(fa.OSVersion), nullStr(hostID), model.StatusActive, s.D.TimeArg(now), id)
	if err != nil {
		return "", false, err
	}
	// Il riferimento della sorgente può mancare se l'asset è stato trovato per UUID.
	var dummy string
	if err := tx.QueryRowContext(ctx, s.q(`SELECT ref FROM asset_ref WHERE ref = ?`), fa.Ref).Scan(&dummy); errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO asset_ref (ref, asset_id, collector, last_seen) VALUES (?,?,?,?)`),
			fa.Ref, id, sc.Collector, s.D.TimeArg(now))
		if err != nil {
			return "", false, err
		}
	} else if err == nil {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset_ref SET last_seen = ? WHERE ref = ?`), s.D.TimeArg(now), fa.Ref); err != nil {
			return "", false, err
		}
	} else {
		return "", false, err
	}
	return id, false, nil
}

// resolveInterface trova o crea un'interfaccia. Gli apparati di rete si
// identificano per nome di porta (le porte possono condividere il MAC); gli
// altri asset per MAC (due schede sulla stessa rete possono avere lo stesso nome).
func (s *Store) resolveInterface(ctx context.Context, tx execer, assetID, kind string, fi collector.FoundInterface, st *IngestStats) (string, error) {
	var id string
	var err error
	byName := fi.MAC == "" || kind == string(model.KindNetDev)
	switch {
	case byName && fi.Name != "":
		err = tx.QueryRowContext(ctx, s.q(`SELECT id FROM interface WHERE asset_id = ? AND name = ?`), assetID, fi.Name).Scan(&id)
	case byName:
		err = tx.QueryRowContext(ctx, s.q(`SELECT id FROM interface WHERE asset_id = ? AND name IS NULL AND mac IS NULL`), assetID).Scan(&id)
	default:
		err = tx.QueryRowContext(ctx, s.q(`SELECT id FROM interface WHERE asset_id = ? AND mac = ?`), assetID, fi.MAC).Scan(&id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		id = NewID()
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO interface (id, asset_id, name, mac, kind) VALUES (?,?,?,?,?)`),
			id, assetID, nullStr(fi.Name), nullStr(fi.MAC), nullStr(fi.Kind))
		st.InterfacesNew++
		return id, err
	}
	if err != nil {
		return "", err
	}
	// Il nome dal guest agent (eth0) è più utile di quello della configurazione (net0).
	if fi.Name != "" && !byName {
		_, err = tx.ExecContext(ctx, s.q(`UPDATE interface SET name = ? WHERE id = ?`), fi.Name, id)
	}
	if err == nil && fi.MAC != "" && byName {
		_, err = tx.ExecContext(ctx, s.q(`UPDATE interface SET mac = ? WHERE id = ?`), fi.MAC, id)
	}
	return id, err
}

// resolveIP inserisce o aggiorna un indirizzo e ne restituisce l'id. Con
// authoritative = false (scansioni) il flag di indirizzo primario non cambia.
func (s *Store) resolveIP(ctx context.Context, tx execer, ifID string, ip collector.FoundIP, source string, now time.Time, authoritative bool, st *IngestStats) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM ip_address WHERE interface_id = ? AND address = ?`+s.addrCast()),
		ifID, s.D.AddrArg(ip.Addr)).Scan(&id)
	netID := s.networkFor(ctx, tx, ip.Addr)
	if errors.Is(err, sql.ErrNoRows) {
		id = NewID()
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO ip_address (id, interface_id, address, family, prefix_len, network_id,
			scope, is_primary, source, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?)`),
			id, ifID, s.D.AddrArg(ip.Addr), int(ip.Addr.Family), nullInt(ip.PrefixLen), nullStr(netID),
			string(ip.Addr.Scope), s.D.Bool(ip.Primary), source, s.D.TimeArg(now), s.D.TimeArg(now))
		st.IPsNew++
		return id, err
	}
	if err != nil {
		return "", err
	}
	st.IPsSeen++
	if authoritative {
		_, err = tx.ExecContext(ctx, s.q(`UPDATE ip_address SET last_seen = ?, prefix_len = COALESCE(?, prefix_len),
			is_primary = ?, network_id = COALESCE(?, network_id) WHERE id = ?`),
			s.D.TimeArg(now), nullInt(ip.PrefixLen), s.D.Bool(ip.Primary), nullStr(netID), id)
	} else {
		_, err = tx.ExecContext(ctx, s.q(`UPDATE ip_address SET last_seen = ?, network_id = COALESCE(?, network_id) WHERE id = ?`),
			s.D.TimeArg(now), nullStr(netID), id)
	}
	return id, err
}

// pruneIPs rimuove dall'interfaccia gli indirizzi che la stessa sorgente
// autorevole non riporta più. Si chiama solo se la sorgente ha riportato
// almeno un indirizzo: una VM spenta non perde i suoi. Gli indirizzi visti da
// altre sorgenti (scansioni, ARP) restano e invecchiano con last_seen.
func (s *Store) pruneIPs(ctx context.Context, tx execer, sc *model.Scan, ifID string, seen map[string]bool, now time.Time, st *IngestStats) error {
	rows, err := s.queryRows(ctx, tx, s.q(`SELECT `+textCol(s.D, "id")+`, `+s.D.AddrSelect("address")+`
		FROM ip_address WHERE interface_id = ? AND source = ?`), ifID, sc.Collector)
	if err != nil {
		return err
	}
	type gone struct {
		id   string
		addr ipaddr.Addr
	}
	var del []gone
	for rows.Next() {
		var id string
		var raw any
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		if seen[id] {
			continue
		}
		a, err := s.D.ScanAddr(raw)
		if err != nil {
			rows.Close()
			return err
		}
		del = append(del, gone{id, a})
	}
	rows.Close()
	for _, g := range del {
		// I servizi visti su quell'indirizzo restano, senza indirizzo.
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE service SET ip_address_id = NULL WHERE ip_address_id = ?`), g.id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM ip_address WHERE id = ?`), g.id); err != nil {
			return err
		}
		if err := s.logChange(ctx, tx, sc, "interface", ifID, "ip_removed", g.addr.String(), "", now, st); err != nil {
			return err
		}
		st.IPsRemoved++
	}
	return nil
}

// addrCast aggiunge il cast per i confronti con un parametro testuale in PostgreSQL.
func (s *Store) addrCast() string {
	if s.D.Name() == "postgres" {
		return "::inet"
	}
	return ""
}

// networkFor restituisce la rete più specifica che contiene l'indirizzo.
func (s *Store) networkFor(ctx context.Context, tx execer, a ipaddr.Addr) string {
	var id string
	var err error
	if s.D.Name() == "postgres" {
		err = tx.QueryRowContext(ctx, `SELECT id FROM network WHERE $1::inet << cidr ORDER BY masklen(cidr) DESC LIMIT 1`,
			a.String()).Scan(&id)
	} else {
		b := a.Bytes16()
		err = tx.QueryRowContext(ctx, s.q(`SELECT id FROM network WHERE family = ? AND ? BETWEEN net_start AND net_end
			ORDER BY net_start DESC, net_end ASC LIMIT 1`), int(a.Family), b).Scan(&id)
	}
	if err != nil {
		return ""
	}
	return id
}
