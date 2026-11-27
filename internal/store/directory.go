// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/model"
)

// dirPayload è ciò che si conserva di un oggetto oltre alle colonne.
type dirPayload struct {
	MACs  []string            `json:"macs,omitempty"`
	IPs   []string            `json:"ips,omitempty"`
	Attrs map[string][]string `json:"attrs,omitempty"`
}

// syncDirectory salva gli oggetti di una ricerca completa e rimuove quelli
// non più presenti nella directory.
func (s *Store) syncDirectory(ctx context.Context, tx execer, sc *model.Scan, res *collector.Result, now time.Time, st *IngestStats) error {
	d := res.Directory
	if d == nil {
		return nil
	}
	var dirID string
	err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM directory WHERE name = ?`), d.Name).Scan(&dirID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		dirID = NewID()
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO directory (id, name, flavor, url, base_dn) VALUES (?,?,?,?,?)`),
			dirID, d.Name, d.Flavor, d.URL, d.BaseDN); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE directory SET flavor = ?, url = ?, base_dn = ? WHERE id = ?`),
			d.Flavor, d.URL, d.BaseDN, dirID); err != nil {
			return err
		}
	}

	seen := map[string]bool{}
	for _, o := range res.DirObjects {
		seen[o.DN] = true
		os := strings.TrimSpace(o.OS + " " + o.OSVersion)
		payload, _ := json.Marshal(dirPayload{MACs: o.MACs, IPs: o.IPs, Attrs: o.Attrs})
		var enabled, logon any
		if o.Enabled != nil {
			enabled = s.D.Bool(*o.Enabled)
		}
		if o.LastLogon != nil {
			logon = s.D.TimeArg(*o.LastLogon)
		}
		var id string
		err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM directory_object WHERE directory_id = ? AND dn = ?`), dirID, o.DN).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO directory_object (id, directory_id, dn, cn, fqdn, os_attr, enabled, last_logon, attributes)
				VALUES (?,?,?,?,?,?,?,?,?)`), NewID(), dirID, o.DN, nullStr(o.CN), nullStr(o.FQDN), nullStr(os), enabled, logon,
				string(payload)); err != nil {
				return err
			}
			st.DirNew++
			continue
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE directory_object SET cn = ?, fqdn = ?, os_attr = ?, enabled = ?, last_logon = ?,
			attributes = ? WHERE id = ?`), nullStr(o.CN), nullStr(o.FQDN), nullStr(os), enabled, logon, string(payload), id); err != nil {
			return err
		}
	}

	rows, err := s.queryRows(ctx, tx, s.q(`SELECT id, dn FROM directory_object WHERE directory_id = ?`), dirID)
	if err != nil {
		return err
	}
	type gone struct{ id, dn string }
	var del []gone
	for rows.Next() {
		var g gone
		if err := rows.Scan(&g.id, &g.dn); err != nil {
			rows.Close()
			return err
		}
		if !seen[g.dn] {
			del = append(del, g)
		}
	}
	rows.Close()
	for _, g := range del {
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM directory_object WHERE id = ?`), g.id); err != nil {
			return err
		}
		if err := s.logChange(ctx, tx, sc, "directory_object", g.id, "removed", g.dn, "", now, st); err != nil {
			return err
		}
		st.DirRemoved++
	}
	return nil
}

type dirObj struct {
	id, dirName, dn, fqdn, os, assetID string
	enabled                            *bool
	payload                            dirPayload
}

func (s *Store) loadDirObjects(ctx context.Context, tx execer) ([]dirObj, error) {
	rows, err := s.queryRows(ctx, tx, `SELECT `+textCol(s.D, "o.id")+`, d.name, o.dn, COALESCE(o.fqdn, ''), COALESCE(o.os_attr, ''),
		COALESCE(`+textCol(s.D, "o.asset_id")+`, ''), o.enabled, `+textCol(s.D, "o.attributes")+`
		FROM directory_object o JOIN directory d ON d.id = o.directory_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []dirObj
	for rows.Next() {
		var o dirObj
		var enabled any
		var attrs sql.NullString
		if err := rows.Scan(&o.id, &o.dirName, &o.dn, &o.fqdn, &o.os, &o.assetID, &enabled, &attrs); err != nil {
			return nil, err
		}
		if enabled != nil {
			b := truthy(enabled)
			o.enabled = &b
		}
		if attrs.Valid {
			json.Unmarshal([]byte(attrs.String), &o.payload)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
