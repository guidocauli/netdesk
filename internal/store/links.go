// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

// syncLinks salva i collegamenti L2 e rimuove, per ogni apparato letto per
// intero, quelli delle sue porte non più visti.
func (s *Store) syncLinks(ctx context.Context, tx execer, sc *model.Scan, res *collector.Result, refs map[string]string, now time.Time, st *IngestStats) error {
	seen := map[string]bool{}
	for _, l := range res.Links {
		localAsset := refs[l.LocalRef]
		if localAsset == "" {
			continue
		}
		localIf, err := s.ifaceByName(ctx, tx, localAsset, l.LocalPort, false)
		if err != nil {
			return err
		}
		if localIf == "" {
			st.LinksUnresolved++
			continue
		}
		remoteIf, err := s.remoteInterface(ctx, tx, localAsset, l)
		if err != nil {
			return err
		}
		if remoteIf == "" {
			st.LinksUnresolved++
			continue
		}
		var id string
		err = tx.QueryRowContext(ctx, s.q(`SELECT id FROM link_l2 WHERE local_interface_id = ? AND remote_interface_id = ? AND method = ?`),
			localIf, remoteIf, l.Method).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			id = NewID()
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO link_l2 (id, local_interface_id, remote_interface_id, method, vlan_id, last_seen)
				VALUES (?,?,?,?,?,?)`), id, localIf, remoteIf, l.Method, nullInt(l.VLAN), s.D.TimeArg(now)); err != nil {
				return err
			}
			st.LinksNew++
		case err != nil:
			return err
		default:
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE link_l2 SET vlan_id = ?, last_seen = ? WHERE id = ?`),
				nullInt(l.VLAN), s.D.TimeArg(now), id); err != nil {
				return err
			}
			st.LinksSeen++
		}
		seen[id] = true
	}

	for _, ref := range res.PolledRefs {
		assetID := refs[ref]
		if assetID == "" {
			continue
		}
		rows, err := s.queryRows(ctx, tx, s.q(`SELECT l.id FROM link_l2 l JOIN interface i ON i.id = l.local_interface_id
			WHERE i.asset_id = ?`), assetID)
		if err != nil {
			return err
		}
		var stale []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			if !seen[id] {
				stale = append(stale, id)
			}
		}
		rows.Close()
		for _, id := range stale {
			if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM link_l2 WHERE id = ?`), id); err != nil {
				return err
			}
			st.LinksRemoved++
		}
	}
	return nil
}

// ifaceByName trova l'interfaccia di un asset per nome; con create la crea se manca.
func (s *Store) ifaceByName(ctx context.Context, tx execer, assetID, name string, create bool) (string, error) {
	if name == "" {
		return "", nil
	}
	var id string
	err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM interface WHERE asset_id = ? AND name = ?`), assetID, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		if !create {
			return "", nil
		}
		id = NewID()
		_, err = tx.ExecContext(ctx, s.q(`INSERT INTO interface (id, asset_id, name, kind) VALUES (?,?,?,?)`), id, assetID, name, "port")
	}
	return id, err
}

// remoteInterface risolve l'altra estremità di un collegamento.
func (s *Store) remoteInterface(ctx context.Context, tx execer, localAsset string, l collector.FoundLink) (string, error) {
	if l.Method == "fdb" {
		// Un MAC appreso: l'interfaccia che lo possiede, preferendo i non apparati di rete.
		var id string
		err := tx.QueryRowContext(ctx, s.q(`SELECT i.id FROM interface i JOIN asset a ON a.id = i.asset_id
			WHERE i.mac = ? AND a.id <> ? AND a.status <> ?
			ORDER BY CASE WHEN a.kind = 'netdev' THEN 1 ELSE 0 END, a.last_seen DESC LIMIT 1`),
			l.RemoteMAC, localAsset, model.StatusRetired).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return id, err
	}

	// Vicino LLDP/CDP: prima l'asset, poi la sua porta.
	remote, kind, err := s.neighborAsset(ctx, tx, localAsset, l)
	if err != nil || remote == "" {
		return "", err
	}
	if id, err := s.ifaceByName(ctx, tx, remote, l.RemotePort, false); err != nil || id != "" {
		return id, err
	}
	if l.RemotePort != "" && strings.Count(l.RemotePort, ":") == 5 { // porta identificata dal MAC
		var id string
		err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM interface WHERE asset_id = ? AND mac = ?`), remote, l.RemotePort).Scan(&id)
		if err == nil || !errors.Is(err, sql.ErrNoRows) {
			return id, err
		}
	}
	// Porta non ancora nota: per un apparato di rete si crea, è un suo dato.
	if kind == string(model.KindNetDev) || l.RemotePort != "" {
		return s.ifaceByName(ctx, tx, remote, l.RemotePort, true)
	}
	return "", nil
}

// neighborAsset trova l'asset di un vicino: indirizzo di gestione, nome, chassis MAC.
func (s *Store) neighborAsset(ctx context.Context, tx execer, localAsset string, l collector.FoundLink) (id, kind string, err error) {
	try := func(q string, args ...any) bool {
		e := tx.QueryRowContext(ctx, s.q(q), args...).Scan(&id, &kind)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			err = e
		}
		return e == nil
	}
	if l.RemoteIP != "" {
		if a, _, perr := ipaddr.Parse(l.RemoteIP); perr == nil &&
			try(`SELECT a.id, a.kind FROM ip_address ip JOIN interface i ON i.id = ip.interface_id JOIN asset a ON a.id = i.asset_id
				WHERE ip.address = ?`+s.addrCast()+` AND a.id <> ? AND a.status NOT IN (?, ?) LIMIT 1`,
				s.D.AddrArg(a), localAsset, model.StatusRetired, model.StatusProvisional) {
			return id, kind, nil
		}
	}
	if err != nil {
		return "", "", err
	}
	name := neighborName(l.RemoteName)
	if name != "" {
		short, _, _ := strings.Cut(name, ".")
		if try(`SELECT id, kind FROM asset WHERE (LOWER(display_name) = ? OR LOWER(display_name) = ?) AND id <> ? AND status <> ? LIMIT 1`,
			name, short, localAsset, model.StatusRetired) {
			return id, kind, nil
		}
	}
	if err != nil {
		return "", "", err
	}
	if l.RemoteMAC != "" && try(`SELECT a.id, a.kind FROM interface i JOIN asset a ON a.id = i.asset_id
		WHERE i.mac = ? AND a.id <> ? AND a.status <> ? LIMIT 1`, l.RemoteMAC, localAsset, model.StatusRetired) {
		return id, kind, nil
	}
	return "", "", err
}

// neighborName normalizza il nome di un vicino: CDP aggiunge spesso il
// numero di serie tra parentesi ("sw01.dominio(FOC1234)").
func neighborName(n string) string {
	if i := strings.Index(n, "("); i > 0 {
		n = n[:i]
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
}

// ingestBindings usa le associazioni IP-MAC (ARP, DHCP) come avvistamenti.
func (s *Store) ingestBindings(ctx context.Context, tx execer, sc *model.Scan, res *collector.Result, now time.Time, st *IngestStats) error {
	for _, b := range res.Bindings {
		if res.BindingsUnknownIgnore {
			assetID, _, err := s.findKnownEndpoint(ctx, tx, b.MAC, b.IP)
			if err != nil {
				return err
			}
			if assetID == "" {
				continue
			}
		}
		name := b.Hostname
		if name == "" {
			name = b.IP.String()
		}
		fa := collector.FoundAsset{Ref: sc.Collector + ":" + b.IP.String(), Kind: "unknown", Name: name, Scanned: true,
			Interfaces: []collector.FoundInterface{{MAC: b.MAC, IPs: []collector.FoundIP{{Addr: b.IP}}}}}
		if err := s.ingestScanned(ctx, tx, sc, fa, now, st); err != nil {
			return err
		}
		st.Bindings++
	}
	return nil
}

// LinkRow è un collegamento L2 leggibile.
type LinkRow struct {
	LocalID     string    `json:"local_id"`
	RemoteID    string    `json:"remote_id"`
	LocalAsset  string    `json:"local_asset"`
	LocalPort   string    `json:"local_port"`
	RemoteAsset string    `json:"remote_asset"`
	RemoteKind  string    `json:"remote_kind"`
	RemotePort  string    `json:"remote_port,omitempty"`
	Method      string    `json:"method"`
	VLAN        int       `json:"vlan,omitempty"`
	LastSeen    time.Time `json:"last_seen"`
}

// ListLinks elenca i collegamenti L2, filtrabili per metodo (lldp, cdp, fdb).
func (s *Store) ListLinks(ctx context.Context, method string) ([]LinkRow, error) {
	q := `SELECT ` + textCol(s.D, "la.id") + `, ` + textCol(s.D, "ra.id") + `, la.display_name, COALESCE(li.name, ''), ra.display_name, ra.kind, COALESCE(ri.name, ''),
		l.method, COALESCE(l.vlan_id, 0), l.last_seen
		FROM link_l2 l
		JOIN interface li ON li.id = l.local_interface_id JOIN asset la ON la.id = li.asset_id
		JOIN interface ri ON ri.id = l.remote_interface_id JOIN asset ra ON ra.id = ri.asset_id`
	var args []any
	if method != "" {
		q += " WHERE l.method = ?"
		args = append(args, method)
	}
	q += " ORDER BY la.display_name, li.name, l.method"
	rows, err := s.DB.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LinkRow
	for rows.Next() {
		var r LinkRow
		var last any
		if err := rows.Scan(&r.LocalID, &r.RemoteID, &r.LocalAsset, &r.LocalPort, &r.RemoteAsset, &r.RemoteKind, &r.RemotePort, &r.Method, &r.VLAN, &last); err != nil {
			return nil, err
		}
		if r.LastSeen, err = ScanTime(last); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
