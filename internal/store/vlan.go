// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/model"
)

// syncInterfaceVLANs allinea le VLAN di un'interfaccia a quanto riportato.
func (s *Store) syncInterfaceVLANs(ctx context.Context, tx execer, sc *model.Scan, ifID string, vlans []collector.FoundPortVLAN, now time.Time, st *IngestStats) error {
	want := map[int]string{}
	for _, v := range vlans {
		if v.VLAN >= 1 && v.VLAN <= 4094 {
			want[v.VLAN] = v.Mode
		}
	}
	rows, err := s.queryRows(ctx, tx, s.q(`SELECT `+textCol(s.D, "id")+`, vlan_id, mode FROM interface_vlan WHERE interface_id = ?`), ifID)
	if err != nil {
		return err
	}
	type cur struct {
		id   string
		mode string
	}
	have := map[int]cur{}
	for rows.Next() {
		var c cur
		var v int
		if err := rows.Scan(&c.id, &v, &c.mode); err != nil {
			rows.Close()
			return err
		}
		have[v] = c
	}
	rows.Close()
	for v, mode := range want {
		c, ok := have[v]
		switch {
		case !ok:
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO interface_vlan (id, interface_id, vlan_id, mode) VALUES (?,?,?,?)`),
				NewID(), ifID, v, mode); err != nil {
				return err
			}
			st.VLANMembersNew++
		case c.mode != mode:
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE interface_vlan SET mode = ? WHERE id = ?`), mode, c.id); err != nil {
				return err
			}
			if err := s.logChange(ctx, tx, sc, "interface", ifID, fmt.Sprintf("vlan %d", v), c.mode, mode, now, st); err != nil {
				return err
			}
		}
	}
	for v, c := range have {
		if _, ok := want[v]; ok {
			continue
		}
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM interface_vlan WHERE id = ?`), c.id); err != nil {
			return err
		}
		if err := s.logChange(ctx, tx, sc, "interface", ifID, fmt.Sprintf("vlan %d", v), c.mode, "", now, st); err != nil {
			return err
		}
		st.VLANMembersRemoved++
	}
	return nil
}

// syncAssetL2 salva VLAN, VNI e MLAG di un asset e la gerarchia delle sue interfacce.
func (s *Store) syncAssetL2(ctx context.Context, tx execer, sc *model.Scan, assetID string, fa collector.FoundAsset, ifIDs map[string]string, now time.Time, st *IngestStats) error {
	// Gerarchia: si aggiorna solo se la sorgente la conosce (almeno un padre riportato).
	hasParents := false
	for _, fi := range fa.Interfaces {
		if fi.Parent != "" {
			hasParents = true
		}
	}
	if hasParents {
		for _, fi := range fa.Interfaces {
			id := ifIDs[fi.Name]
			if id == "" {
				continue
			}
			var parent any
			if p := ifIDs[fi.Parent]; p != "" && p != id {
				parent = p
			}
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE interface SET parent_id = ? WHERE id = ?`), parent, id); err != nil {
				return err
			}
		}
	}

	if fa.VLANsKnown {
		want := map[int]string{}
		for _, v := range fa.VLANs {
			if v.ID >= 1 && v.ID <= 4094 {
				want[v.ID] = v.Name
			}
		}
		have := map[int]string{}
		rows, err := s.queryRows(ctx, tx, s.q(`SELECT `+textCol(s.D, "id")+`, vlan_id FROM vlan WHERE asset_id = ?`), assetID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var v int
			if err := rows.Scan(&id, &v); err != nil {
				rows.Close()
				return err
			}
			have[v] = id
		}
		rows.Close()
		for v, name := range want {
			if id, ok := have[v]; ok {
				if _, err := tx.ExecContext(ctx, s.q(`UPDATE vlan SET name = ?, last_seen = ? WHERE id = ?`), nullStr(name), s.D.TimeArg(now), id); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO vlan (id, asset_id, vlan_id, name, last_seen) VALUES (?,?,?,?,?)`),
				NewID(), assetID, v, nullStr(name), s.D.TimeArg(now)); err != nil {
				return err
			}
			st.VLANsNew++
		}
		for v, id := range have {
			if _, ok := want[v]; !ok {
				if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM vlan WHERE id = ?`), id); err != nil {
					return err
				}
				if err := s.logChange(ctx, tx, sc, "asset", assetID, "vlan", fmt.Sprint(v), "", now, st); err != nil {
					return err
				}
			}
		}
	}

	if fa.VNIsKnown {
		want := map[int]collector.FoundVNI{}
		for _, v := range fa.VNIs {
			if v.VNI >= 1 && v.VNI <= 16777215 {
				want[v.VNI] = v
			}
		}
		have := map[int]string{}
		rows, err := s.queryRows(ctx, tx, s.q(`SELECT `+textCol(s.D, "id")+`, vni FROM vxlan_vni WHERE asset_id = ?`), assetID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var v int
			if err := rows.Scan(&id, &v); err != nil {
				rows.Close()
				return err
			}
			have[v] = id
		}
		rows.Close()
		for n, v := range want {
			remotes, _ := json.Marshal(v.RemoteVTEPs)
			if id, ok := have[n]; ok {
				if _, err := tx.ExecContext(ctx, s.q(`UPDATE vxlan_vni SET vlan_id = ?, vrf = ?, source_ip = ?, remote_vteps = ?, last_seen = ? WHERE id = ?`),
					nullInt(v.VLAN), nullStr(v.VRF), nullStr(v.SourceIP), string(remotes), s.D.TimeArg(now), id); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO vxlan_vni (id, asset_id, vni, vlan_id, vrf, source_ip, remote_vteps, last_seen)
				VALUES (?,?,?,?,?,?,?,?)`), NewID(), assetID, n, nullInt(v.VLAN), nullStr(v.VRF), nullStr(v.SourceIP),
				string(remotes), s.D.TimeArg(now)); err != nil {
				return err
			}
			st.VNIsNew++
		}
		for n, id := range have {
			if _, ok := want[n]; !ok {
				if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM vxlan_vni WHERE id = ?`), id); err != nil {
					return err
				}
				if err := s.logChange(ctx, tx, sc, "asset", assetID, "vni", fmt.Sprint(n), "", now, st); err != nil {
					return err
				}
			}
		}
	}

	if fa.MLAGKnown || fa.MLAG != nil {
		var id string
		err := tx.QueryRowContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+` FROM mlag WHERE asset_id = ?`), assetID).Scan(&id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		m := fa.MLAG
		switch {
		case m == nil && id != "":
			_, err = tx.ExecContext(ctx, s.q(`DELETE FROM mlag WHERE id = ?`), id)
		case m != nil && id == "":
			_, err = tx.ExecContext(ctx, s.q(`INSERT INTO mlag (id, asset_id, domain_id, peer_address, peer_link, local_interface, state, last_seen)
				VALUES (?,?,?,?,?,?,?,?)`), NewID(), assetID, m.DomainID, nullStr(m.PeerAddress), nullStr(m.PeerLink),
				nullStr(m.LocalInterface), nullStr(m.State), s.D.TimeArg(now))
		case m != nil:
			_, err = tx.ExecContext(ctx, s.q(`UPDATE mlag SET domain_id = ?, peer_address = ?, peer_link = ?, local_interface = ?, state = ?,
				last_seen = ? WHERE id = ?`), m.DomainID, nullStr(m.PeerAddress), nullStr(m.PeerLink), nullStr(m.LocalInterface),
				nullStr(m.State), s.D.TimeArg(now), id)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// VLANMember è un'interfaccia che appartiene a una VLAN.
type VLANMember struct {
	Asset     string `json:"asset"`
	Kind      string `json:"kind"`
	Interface string `json:"interface"`
	Mode      string `json:"mode"`
}

// VLANInfo riassume una VLAN su tutta la rete.
type VLANInfo struct {
	VLAN     int          `json:"vlan"`
	Names    []string     `json:"names,omitempty"`
	Devices  []string     `json:"devices,omitempty"` // apparati che la definiscono
	Networks []string     `json:"networks,omitempty"`
	VNIs     []int        `json:"vnis,omitempty"`
	Members  []VLANMember `json:"members,omitempty"`
	Count    int          `json:"member_count"`
}

// ListVLANs riassume le VLAN; con vlan > 0 restituisce solo quella, con i membri.
func (s *Store) ListVLANs(ctx context.Context, vlan int) ([]VLANInfo, error) {
	info := map[int]*VLANInfo{}
	get := func(v int) *VLANInfo {
		if info[v] == nil {
			info[v] = &VLANInfo{VLAN: v}
		}
		return info[v]
	}
	filter := func(col string) (string, []any) {
		if vlan > 0 {
			return " WHERE " + col + " = ?", []any{vlan}
		}
		return "", nil
	}
	where, args := filter("v.vlan_id")
	rows, err := s.DB.QueryContext(ctx, s.q(`SELECT v.vlan_id, COALESCE(v.name, ''), a.display_name FROM vlan v
		JOIN asset a ON a.id = v.asset_id`+where), args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v int
		var name, dev string
		if err := rows.Scan(&v, &name, &dev); err != nil {
			rows.Close()
			return nil, err
		}
		x := get(v)
		x.Devices = appendUnique(x.Devices, dev)
		if name != "" {
			x.Names = appendUnique(x.Names, name)
		}
	}
	rows.Close()

	where, args = filter("iv.vlan_id")
	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT iv.vlan_id, iv.mode, a.display_name, a.kind, COALESCE(i.name, '')
		FROM interface_vlan iv JOIN interface i ON i.id = iv.interface_id JOIN asset a ON a.id = i.asset_id`+where+`
		ORDER BY a.display_name, i.name`), args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v int
		var m VLANMember
		if err := rows.Scan(&v, &m.Mode, &m.Asset, &m.Kind, &m.Interface); err != nil {
			rows.Close()
			return nil, err
		}
		x := get(v)
		x.Count++
		if vlan > 0 {
			x.Members = append(x.Members, m)
		}
	}
	rows.Close()

	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT vlan_id, cidr FROM network WHERE vlan_id IS NOT NULL`+andVLAN(vlan)), vlanArgs(vlan)...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v int
		var cidr string
		if err := rows.Scan(&v, &cidr); err != nil {
			rows.Close()
			return nil, err
		}
		x := get(v)
		x.Networks = appendUnique(x.Networks, cidr)
	}
	rows.Close()

	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT DISTINCT vlan_id, vni FROM vxlan_vni WHERE vlan_id IS NOT NULL`+andVLAN(vlan)), vlanArgs(vlan)...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v, vni int
		if err := rows.Scan(&v, &vni); err != nil {
			rows.Close()
			return nil, err
		}
		x := get(v)
		if !containsInt(x.VNIs, vni) {
			x.VNIs = append(x.VNIs, vni)
		}
	}
	rows.Close()

	out := make([]VLANInfo, 0, len(info))
	for _, x := range info {
		sort.Strings(x.Names)
		sort.Strings(x.Devices)
		sort.Ints(x.VNIs)
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VLAN < out[j].VLAN })
	return out, nil
}

// VNIInfo è un VNI su un VTEP.
type VNIInfo struct {
	VNI         int      `json:"vni"`
	VLAN        int      `json:"vlan,omitempty"`
	VRF         string   `json:"vrf,omitempty"`
	Device      string   `json:"device"`
	DeviceID    string   `json:"device_id,omitempty"`
	SourceIP    string   `json:"source_ip,omitempty"`
	RemoteVTEPs []string `json:"remote_vteps,omitempty"`
	Networks    []string `json:"networks,omitempty"` // reti con questo VNI (es. Proxmox SDN)
}

// ListVNIs elenca i VNI per VTEP, con le reti importate che usano lo stesso VNI.
func (s *Store) ListVNIs(ctx context.Context) ([]VNIInfo, error) {
	nets := map[int][]string{}
	rows, err := s.DB.QueryContext(ctx, `SELECT vni, cidr FROM network WHERE vni IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var vni int
		var cidr string
		if err := rows.Scan(&vni, &cidr); err != nil {
			rows.Close()
			return nil, err
		}
		nets[vni] = append(nets[vni], cidr)
	}
	rows.Close()
	rows, err = s.DB.QueryContext(ctx, `SELECT x.vni, COALESCE(x.vlan_id, 0), COALESCE(x.vrf, ''), a.display_name, `+textCol(s.D, "a.id")+`,
		COALESCE(x.source_ip, ''), COALESCE(x.remote_vteps, '') FROM vxlan_vni x JOIN asset a ON a.id = x.asset_id
		ORDER BY x.vni, a.display_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VNIInfo
	seen := map[int]bool{}
	for rows.Next() {
		var v VNIInfo
		var remotes string
		if err := rows.Scan(&v.VNI, &v.VLAN, &v.VRF, &v.Device, &v.DeviceID, &v.SourceIP, &remotes); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(remotes), &v.RemoteVTEPs)
		v.Networks = nets[v.VNI]
		seen[v.VNI] = true
		out = append(out, v)
	}
	// VNI noti solo come reti (VXLAN di Proxmox SDN senza VTEP interrogati).
	for vni, cidrs := range nets {
		if !seen[vni] {
			out = append(out, VNIInfo{VNI: vni, Networks: cidrs})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].VNI < out[j].VNI })
	return out, rows.Err()
}

func andVLAN(vlan int) string {
	if vlan > 0 {
		return " AND vlan_id = ?"
	}
	return ""
}

func vlanArgs(vlan int) []any {
	if vlan > 0 {
		return []any{vlan}
	}
	return nil
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
