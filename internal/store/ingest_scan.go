// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

// MinOSAccuracy è l'accuratezza minima di una stima del SO (nmap) per
// registrarla su un asset che non ha già un sistema operativo dichiarato.
const MinOSAccuracy = 90

// ingestScanned aggancia un host visto dalla rete a un asset noto, per MAC o
// per indirizzo già registrato da una sorgente autorevole; altrimenti crea
// (o ritrova) un asset provvisorio con il relativo finding.
func (s *Store) ingestScanned(ctx context.Context, tx execer, sc *model.Scan, fa collector.FoundAsset, now time.Time, st *IngestStats) error {
	if len(fa.Interfaces) == 0 || len(fa.Interfaces[0].IPs) == 0 {
		return nil
	}
	fi := fa.Interfaces[0]
	addr := fi.IPs[0].Addr
	assetID, ifID, err := s.findKnownEndpoint(ctx, tx, fi.MAC, addr)
	if err != nil {
		return err
	}
	provisional := false
	ipIDs := map[string]string{}
	if assetID == "" {
		// Provvisorio già creato da una scansione precedente?
		err = tx.QueryRowContext(ctx, s.q(`SELECT r.asset_id FROM asset_ref r JOIN asset a ON a.id = r.asset_id
			WHERE r.ref = ? AND a.status <> ?`), fa.Ref, model.StatusRetired).Scan(&assetID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			var ipID string
			assetID, ifID, ipID, err = s.createProvisional(ctx, tx, addr, fi.MAC, fa.Name, sc.Collector, now)
			if err != nil {
				return err
			}
			ipIDs[addr.String()] = ipID
			if _, err = tx.ExecContext(ctx, s.q(`INSERT INTO asset_ref (ref, asset_id, collector, last_seen) VALUES (?,?,?,?)`),
				fa.Ref, assetID, sc.Collector, s.D.TimeArg(now)); err != nil {
				return err
			}
			st.Provisional++
			st.AssetsNew++
			st.IPsNew++
		case err != nil:
			return err
		default:
			st.AssetsSeen++
			if ifID, err = s.firstInterface(ctx, tx, assetID); err != nil {
				return err
			}
		}
		provisional = true
	} else {
		st.Attached++
		st.AssetsSeen++
	}

	// Indirizzi: tutti quelli visti, senza toccare il flag di primario.
	for _, ip := range fi.IPs {
		if _, done := ipIDs[ip.Addr.String()]; done {
			continue
		}
		id, err := s.resolveIP(ctx, tx, ifID, ip, sc.Collector, now, false, st)
		if err != nil {
			return err
		}
		ipIDs[ip.Addr.String()] = id
	}
	if fi.MAC != "" {
		// Il MAC si registra solo se nessun'altra interfaccia lo ha già (MAC condivisi).
		var other int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM interface WHERE mac = ? AND id <> ?`), fi.MAC, ifID).Scan(&other); err != nil {
			return err
		}
		if other == 0 {
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE interface SET mac = ? WHERE id = ? AND mac IS NULL`), fi.MAC, ifID); err != nil {
				return err
			}
		}
	}

	// Asset: ultimo avvistamento e, se manca, il SO stimato.
	upd := `UPDATE asset SET last_seen = ? WHERE id = ?`
	args := []any{s.D.TimeArg(now), assetID}
	if fa.OSName != "" && fa.OSAccuracy >= MinOSAccuracy {
		upd = `UPDATE asset SET last_seen = ?, os_name = COALESCE(os_name, ?) WHERE id = ?`
		args = []any{s.D.TimeArg(now), fa.OSName, assetID}
	}
	if provisional && fa.Name != "" && fa.Name != addr.String() {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET display_name = ? WHERE id = ?`), fa.Name, assetID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, s.q(upd), args...); err != nil {
		return err
	}
	if !provisional {
		// Un asset noto rivisto in rete torna attivo.
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET status = ? WHERE id = ? AND status = ?`),
			model.StatusActive, assetID, model.StatusStale); err != nil {
			return err
		}
	}

	for _, svc := range fa.Services {
		if err := s.upsertService(ctx, tx, sc, assetID, ipIDs[svc.Addr.String()], svc, now, st); err != nil {
			return err
		}
	}
	return nil
}

// findKnownEndpoint cerca l'asset non provvisorio che ha già quell'indirizzo
// e, in mancanza, quello con quel MAC. L'indirizzo viene prima: un MAC può
// essere condiviso (proxy ARP, VRRP, router) e sposterebbe l'IP sull'asset sbagliato.
func (s *Store) findKnownEndpoint(ctx context.Context, tx execer, mac string, addr ipaddr.Addr) (assetID, ifID string, err error) {
	if addr.Scope != ipaddr.ScopeLinkLocal { // un link-local non identifica nulla fuori dal suo segmento
		err = tx.QueryRowContext(ctx, s.q(`SELECT a.id, i.id FROM ip_address ip
			JOIN interface i ON i.id = ip.interface_id JOIN asset a ON a.id = i.asset_id
			WHERE ip.address = ?`+s.addrCast()+` AND a.status NOT IN (?, ?) ORDER BY ip.last_seen DESC LIMIT 1`),
			s.D.AddrArg(addr), model.StatusProvisional, model.StatusRetired).Scan(&assetID, &ifID)
		if err == nil || !errors.Is(err, sql.ErrNoRows) {
			return assetID, ifID, err
		}
	}
	if mac == "" {
		return "", "", nil
	}
	err = tx.QueryRowContext(ctx, s.q(`SELECT a.id, i.id FROM interface i JOIN asset a ON a.id = i.asset_id
		WHERE i.mac = ? AND a.status NOT IN (?, ?) ORDER BY a.last_seen DESC LIMIT 1`),
		mac, model.StatusProvisional, model.StatusRetired).Scan(&assetID, &ifID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return assetID, ifID, err
}

func (s *Store) firstInterface(ctx context.Context, tx execer, assetID string) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM interface WHERE asset_id = ? ORDER BY id LIMIT 1`), assetID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		id = NewID()
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO interface (id, asset_id, kind) VALUES (?,?,?)`), id, assetID, "unknown")
	}
	return id, err
}

// createProvisional crea asset, interfaccia e indirizzo provvisori e apre il finding.
func (s *Store) createProvisional(ctx context.Context, tx execer, addr ipaddr.Addr, mac, name, source string, now time.Time) (assetID, ifID, ipID string, err error) {
	assetID, ifID, ipID = NewID(), NewID(), NewID()
	if name == "" {
		name = addr.String()
	}
	stmts := []struct {
		q    string
		args []any
	}{
		{`INSERT INTO asset (id, kind, display_name, status, first_seen, last_seen) VALUES (?,?,?,?,?,?)`,
			[]any{assetID, model.KindUnknown, name, model.StatusProvisional, s.D.TimeArg(now), s.D.TimeArg(now)}},
		{`INSERT INTO interface (id, asset_id, mac, kind) VALUES (?,?,?,?)`, []any{ifID, assetID, nullStr(mac), "unknown"}},
		{`INSERT INTO ip_address (id, interface_id, address, family, network_id, scope, is_primary, source, first_seen, last_seen)
			VALUES (?,?,?,?,?,?,?,?,?,?)`,
			[]any{ipID, ifID, s.D.AddrArg(addr), int(addr.Family), nullStr(s.networkFor(ctx, tx, addr)), string(addr.Scope),
				s.D.Bool(true), source, s.D.TimeArg(now), s.D.TimeArg(now)}},
		{`INSERT INTO finding (id, rule, severity, subject_ref, detail, opened_at) VALUES (?,?,?,?,?,?)`,
			[]any{NewID(), RuleProvisional, SeverityWarning, "asset:" + assetID,
				fmt.Sprintf(`{"address":%q,"source":%q}`, addr.String(), source), s.D.TimeArg(now)}},
	}
	for _, st := range stmts {
		if _, err := tx.ExecContext(ctx, s.q(st.q), st.args...); err != nil {
			return "", "", "", err
		}
	}
	return assetID, ifID, ipID, nil
}

// ProvisionalAssetForIP crea un asset provvisorio per un IP visto solo in
// scansione, con interfaccia, indirizzo e finding.
func (s *Store) ProvisionalAssetForIP(ctx context.Context, addr ipaddr.Addr, source string) (*model.Asset, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	id, _, _, err := s.createProvisional(ctx, tx, addr, "", "", source, now)
	if err != nil {
		return nil, err
	}
	return &model.Asset{ID: id, Kind: model.KindUnknown, DisplayName: addr.String(),
		Status: model.StatusProvisional, FirstSeen: now, LastSeen: now}, tx.Commit()
}

func (s *Store) upsertService(ctx context.Context, tx execer, sc *model.Scan, assetID, ipID string, svc collector.FoundService, now time.Time, st *IngestStats) error {
	var id, state string
	err := tx.QueryRowContext(ctx, s.q(`SELECT id, state FROM service WHERE asset_id = ? AND ip_address_id = ? AND proto = ? AND port = ?`),
		assetID, ipID, svc.Proto, svc.Port).Scan(&id, &state)
	desc := fmt.Sprintf("%s/%d %s", svc.Proto, svc.Port, svc.State)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO service (id, asset_id, ip_address_id, proto, port, state, product, version,
			first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)`),
			NewID(), assetID, nullStr(ipID), svc.Proto, svc.Port, svc.State,
			nullStr(strings.TrimSpace(svc.Name+" "+svc.Product)), nullStr(svc.Version),
			s.D.TimeArg(now), s.D.TimeArg(now)); err != nil {
			return err
		}
		st.ServicesNew++
		return s.logChange(ctx, tx, sc, "asset", assetID, "service", "", desc, now, st)
	}
	if err != nil {
		return err
	}
	if state != svc.State {
		if err := s.logChange(ctx, tx, sc, "asset", assetID, "service", fmt.Sprintf("%s/%d %s", svc.Proto, svc.Port, state), desc, now, st); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, s.q(`UPDATE service SET state = ?, product = COALESCE(?, product), version = COALESCE(?, version),
		last_seen = ? WHERE id = ?`), svc.State, nullStr(strings.TrimSpace(svc.Name+" "+svc.Product)), nullStr(svc.Version),
		s.D.TimeArg(now), id)
	return err
}

func (s *Store) logChange(ctx context.Context, tx execer, sc *model.Scan, entity, entityID, field, oldV, newV string, now time.Time, st *IngestStats) error {
	_, err := tx.ExecContext(ctx, s.q(`INSERT INTO change_log (scan_id, entity, entity_id, field, old_value, new_value, changed_at)
		VALUES (?,?,?,?,?,?,?)`), sc.ID, entity, entityID, field, nullStr(oldV), nullStr(newV), s.D.TimeArg(now))
	if err == nil {
		st.Changes++
	}
	return err
}

// recKey è la chiave univoca di un record DNS.
func recKey(r collector.FoundDNSRecord) string {
	h := sha256.Sum256([]byte(strings.Join([]string{r.Server, r.Zone, r.Name, r.Type, r.Value}, "|")))
	return hex.EncodeToString(h[:])
}

// syncDNS aggiorna i record e, per ogni zona trasferita per intero, rimuove
// quelli non più presenti registrandoli nel change_log.
func (s *Store) syncDNS(ctx context.Context, tx execer, sc *model.Scan, res *collector.Result, now time.Time, st *IngestStats) error {
	seen := map[string]bool{}
	for _, r := range res.DNSRecords {
		k := recKey(r)
		seen[k] = true
		var id string
		err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM dns_record WHERE rec_key = ?`), k).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO dns_record (id, server, zone, name, type, value, ttl, rec_key, first_seen, last_seen)
				VALUES (?,?,?,?,?,?,?,?,?,?)`), NewID(), r.Server, r.Zone, r.Name, r.Type, r.Value, r.TTL, k,
				s.D.TimeArg(now), s.D.TimeArg(now)); err != nil {
				return err
			}
			st.DNSNew++
			continue
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE dns_record SET ttl = ?, last_seen = ? WHERE id = ?`), r.TTL, s.D.TimeArg(now), id); err != nil {
			return err
		}
	}
	for _, z := range res.Zones {
		rows, err := s.queryRows(ctx, tx, s.q(`SELECT id, rec_key, name, type, value FROM dns_record WHERE server = ? AND zone = ?`), z.Server, z.Zone)
		if err != nil {
			return err
		}
		type gone struct{ id, desc string }
		var del []gone
		for rows.Next() {
			var id, k, name, typ, val string
			if err := rows.Scan(&id, &k, &name, &typ, &val); err != nil {
				rows.Close()
				return err
			}
			if !seen[k] {
				del = append(del, gone{id, fmt.Sprintf("%s %s %s", name, typ, val)})
			}
		}
		rows.Close()
		for _, g := range del {
			if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM dns_record WHERE id = ?`), g.id); err != nil {
				return err
			}
			if err := s.logChange(ctx, tx, sc, "dns_record", g.id, "removed", g.desc, "", now, st); err != nil {
				return err
			}
			st.DNSRemoved++
		}
	}
	return nil
}

// queryRows esegue una query su una transazione o sul database.
func (s *Store) queryRows(ctx context.Context, tx execer, q string, args ...any) (*sql.Rows, error) {
	if t, ok := tx.(interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	}); ok {
		return t.QueryContext(ctx, q, args...)
	}
	return nil, errors.New("query non supportata su questo esecutore")
}
