// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

// ErrNotFound indica un oggetto inesistente.
var ErrNotFound = errors.New("non trovato")

// Summary è il riepilogo per la pagina iniziale.
type Summary struct {
	AssetsByKind   map[string]int `json:"assets_by_kind"`
	AssetsByStatus map[string]int `json:"assets_by_status"`
	FindingsBySev  map[string]int `json:"findings_by_severity"`
	FindingsByRule map[string]int `json:"findings_by_rule"`
	// Vulnerabilità: finding aperti per gravità (critical, warning, info),
	// asset coinvolti, asset con inventario dei pacchetti, ultimo controllo.
	VulnsBySev       map[string]int `json:"vulns_by_severity"`
	AssetsVulnerable int            `json:"assets_vulnerable"`
	PackagesAssets   int            `json:"assets_with_packages"`
	LastVulnCheck    *time.Time     `json:"last_vuln_check,omitempty"`
	Networks         int            `json:"networks"`
	VLANs            int            `json:"vlans"`
	VNIs             int            `json:"vnis"`
	LinksByMethod    map[string]int `json:"links_by_method"`
	IPs              int            `json:"ips"`
	LastScans        []ScanRow      `json:"last_scans"`
}

// ScanRow è una raccolta, per lo storico.
type ScanRow struct {
	ID         string          `json:"id"`
	Collector  string          `json:"collector"`
	Target     string          `json:"target"`
	Status     string          `json:"status"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	Stats      json.RawMessage `json:"stats,omitempty"`
}

func (s *Store) countBy(ctx context.Context, q string, args ...any) (map[string]int, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

func (s *Store) count(ctx context.Context, q string) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, q).Scan(&n)
	return n, err
}

// Summary calcola il riepilogo.
func (s *Store) Summary(ctx context.Context) (*Summary, error) {
	sum := &Summary{}
	var err error
	if sum.AssetsByKind, err = s.countBy(ctx, `SELECT kind, COUNT(*) FROM asset WHERE status <> ? GROUP BY kind`, model.StatusRetired); err != nil {
		return nil, err
	}
	if sum.AssetsByStatus, err = s.countBy(ctx, `SELECT status, COUNT(*) FROM asset GROUP BY status`); err != nil {
		return nil, err
	}
	if sum.FindingsBySev, err = s.countBy(ctx, `SELECT severity, COUNT(*) FROM finding WHERE `+openFindingSQL+` AND rule <> ? GROUP BY severity`,
		s.D.TimeArg(time.Now().UTC()), RuleVulnerable); err != nil {
		return nil, err
	}
	if sum.VulnsBySev, err = s.countBy(ctx, `SELECT severity, COUNT(*) FROM finding WHERE `+openFindingSQL+` AND rule = ? GROUP BY severity`,
		s.D.TimeArg(time.Now().UTC()), RuleVulnerable); err != nil {
		return nil, err
	}
	if err := s.countVulns(ctx, s.D.TimeArg(time.Now().UTC()), func(string, int, int) { sum.AssetsVulnerable++ }); err != nil {
		return nil, err
	}
	if sum.PackagesAssets, err = s.count(ctx, `SELECT COUNT(*) FROM asset WHERE pkg_seen IS NOT NULL AND status <> 'retired'`); err != nil {
		return nil, err
	}
	if checks, err := s.ListVulnChecks(ctx, 1); err != nil {
		return nil, err
	} else if len(checks) > 0 {
		sum.LastVulnCheck = &checks[0].CheckedAt
	}
	if sum.FindingsByRule, err = s.countBy(ctx, `SELECT rule, COUNT(*) FROM finding WHERE `+openFindingSQL+` GROUP BY rule`, s.D.TimeArg(time.Now().UTC())); err != nil {
		return nil, err
	}
	if sum.LinksByMethod, err = s.countBy(ctx, `SELECT method, COUNT(*) FROM link_l2 GROUP BY method`); err != nil {
		return nil, err
	}
	for _, c := range []struct {
		dst *int
		q   string
	}{
		{&sum.Networks, `SELECT COUNT(*) FROM network`},
		{&sum.VLANs, `SELECT COUNT(DISTINCT vlan_id) FROM vlan`},
		{&sum.VNIs, `SELECT COUNT(DISTINCT vni) FROM vxlan_vni`},
		{&sum.IPs, `SELECT COUNT(*) FROM ip_address`},
	} {
		if *c.dst, err = s.count(ctx, c.q); err != nil {
			return nil, err
		}
	}
	if sum.LastScans, err = s.ListScans(ctx, 10); err != nil {
		return nil, err
	}
	return sum, nil
}

// ListScans restituisce le ultime raccolte.
func (s *Store) ListScans(ctx context.Context, limit int) ([]ScanRow, error) {
	if limit < 1 || limit > 1000 {
		limit = 50
	}
	rows, err := s.DB.QueryContext(ctx, fmt.Sprintf(`SELECT `+textCol(s.D, "id")+`, collector, target, status, started_at, finished_at,
		`+textCol(s.D, "stats")+` FROM scan ORDER BY started_at DESC LIMIT %d`, limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanRow{}
	for rows.Next() {
		var r ScanRow
		var started, finished any
		var stats sql.NullString
		if err := rows.Scan(&r.ID, &r.Collector, &r.Target, &r.Status, &started, &finished, &stats); err != nil {
			return nil, err
		}
		if r.StartedAt, err = ScanTime(started); err != nil {
			return nil, err
		}
		if finished != nil {
			t, err := ScanTime(finished)
			if err != nil {
				return nil, err
			}
			r.FinishedAt = &t
		}
		if stats.Valid && stats.String != "" && stats.String != "null" {
			r.Stats = json.RawMessage(stats.String)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AssetRow è una riga dell'inventario.
type AssetRow struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Status   string   `json:"status"`
	OS       string   `json:"os,omitempty"`
	IPs      []string `json:"ips,omitempty"` // primario per primo, link-local esclusi
	Findings int      `json:"findings"`
	Warnings int      `json:"warnings"` // finding aperti di gravità warning o critical
	// Vulns: pacchetti con vulnerabilità note aperte e non accettate;
	// VulnsCritical quelli con almeno una vulnerabilità critica.
	Vulns         int       `json:"vulns,omitempty"`
	VulnsCritical int       `json:"vulns_critical,omitempty"`
	LastSeen      time.Time `json:"last_seen"`
}

// AssetFilter seleziona l'inventario.
type AssetFilter struct {
	Kind   string
	Status string // vuoto = tutti tranne i ritirati
	Query  string // nome o indirizzo, senza distinzione di maiuscole
	Limit  int
}

// ListAssets restituisce l'inventario con indirizzi e finding aperti.
func (s *Store) ListAssets(ctx context.Context, f AssetFilter) ([]AssetRow, error) {
	q := `SELECT ` + textCol(s.D, "id") + `, display_name, kind, status, COALESCE(os_name, ''), last_seen FROM asset`
	var where []string
	var args []any
	if f.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, f.Kind)
	}
	if f.Status != "" {
		where = append(where, "status = ?")
		args = append(args, f.Status)
	} else {
		where = append(where, "status <> ?")
		args = append(args, model.StatusRetired)
	}
	q += " WHERE " + strings.Join(where, " AND ") + " ORDER BY display_name"
	rows, err := s.DB.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	var out []AssetRow
	byID := map[string]int{}
	for rows.Next() {
		var a AssetRow
		var last any
		if err := rows.Scan(&a.ID, &a.Name, &a.Kind, &a.Status, &a.OS, &last); err != nil {
			rows.Close()
			return nil, err
		}
		if a.LastSeen, err = ScanTime(last); err != nil {
			rows.Close()
			return nil, err
		}
		byID[a.ID] = len(out)
		out = append(out, a)
	}
	rows.Close()

	ips, err := s.assetIPs(ctx)
	if err != nil {
		return nil, err
	}
	for id, list := range ips {
		if i, ok := byID[id]; ok {
			out[i].IPs = list
		}
	}
	nowArg := s.D.TimeArg(time.Now().UTC())
	counts, err := s.countBy(ctx, `SELECT subject_ref, COUNT(*) FROM finding WHERE `+openFindingSQL+` AND subject_ref LIKE 'asset:%' GROUP BY subject_ref`, nowArg)
	if err != nil {
		return nil, err
	}
	for ref, n := range counts {
		if i, ok := byID[strings.TrimPrefix(ref, "asset:")]; ok {
			out[i].Findings = n
		}
	}
	warns, err := s.countBy(ctx, `SELECT subject_ref, COUNT(*) FROM finding WHERE `+openFindingSQL+` AND severity IN (?, ?)
		AND subject_ref LIKE 'asset:%' GROUP BY subject_ref`, nowArg, SeverityWarning, SeverityCritical)
	if err != nil {
		return nil, err
	}
	for ref, n := range warns {
		if i, ok := byID[strings.TrimPrefix(ref, "asset:")]; ok {
			out[i].Warnings = n
		}
	}
	if err := s.countVulns(ctx, nowArg, func(id string, n, crit int) {
		if i, ok := byID[id]; ok {
			out[i].Vulns, out[i].VulnsCritical = n, crit
		}
	}); err != nil {
		return nil, err
	}

	if qy := strings.ToLower(strings.TrimSpace(f.Query)); qy != "" {
		filtered := out[:0]
		for _, a := range out {
			match := strings.Contains(strings.ToLower(a.Name), qy) || strings.Contains(strings.ToLower(a.OS), qy)
			for _, ip := range a.IPs {
				match = match || strings.Contains(ip, qy)
			}
			if match {
				filtered = append(filtered, a)
			}
		}
		out = filtered
	}
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	if out == nil {
		out = []AssetRow{}
	}
	return out, nil
}

// assetIPs restituisce gli indirizzi non link-local di ogni asset, primario per primo.
func (s *Store) assetIPs(ctx context.Context) (map[string][]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+textCol(s.D, "i.asset_id")+`, `+s.D.AddrSelect("ip.address")+`, ip.is_primary, ip.scope
		FROM ip_address ip JOIN interface i ON i.id = ip.interface_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type ipr struct {
		addr    string
		primary bool
	}
	tmp := map[string][]ipr{}
	for rows.Next() {
		var id, scope string
		var raw, primary any
		if err := rows.Scan(&id, &raw, &primary, &scope); err != nil {
			return nil, err
		}
		if scope == string(ipaddr.ScopeLinkLocal) {
			continue
		}
		a, err := s.D.ScanAddr(raw)
		if err != nil {
			return nil, err
		}
		tmp[id] = append(tmp[id], ipr{a.String(), truthy(primary)})
	}
	out := map[string][]string{}
	for id, l := range tmp {
		sort.SliceStable(l, func(i, j int) bool { return l[i].primary && !l[j].primary })
		for _, x := range l {
			out[id] = append(out[id], x.addr)
		}
	}
	return out, rows.Err()
}

// AssetDetail è la scheda completa di un asset.
type AssetDetail struct {
	AssetRow
	HostedOn    string            `json:"hosted_on,omitempty"`
	HostedOnID  string            `json:"hosted_on_id,omitempty"`
	VMUUID      string            `json:"vm_uuid,omitempty"`
	Owner       string            `json:"owner,omitempty"`
	Notes       string            `json:"notes,omitempty"`
	NameLocked  bool              `json:"name_locked,omitempty"` // nome scelto a mano, non sovrascritto dalle scansioni
	Refs        []string          `json:"refs,omitempty"`
	Interfaces  []IfaceDetail     `json:"interfaces"`
	Services    []ServiceRow      `json:"services"`
	Links       []LinkRow         `json:"links"`
	Directory   []DirRow          `json:"directory"`
	FindingList []FindingRow      `json:"finding_list"`
	Changes     []ChangeRow       `json:"changes"`
	Guests      []string          `json:"guests,omitempty"` // VM ospitate, per un hypervisor
	VLANs       []collectorVLAN   `json:"vlans,omitempty"`  // VLAN definite (apparati)
	VNIs        []VNIInfo         `json:"vnis,omitempty"`
	MLAG        map[string]string `json:"mlag,omitempty"`
	// Inventario dei pacchetti (sorgente ssh): numero, distribuzione, lettura.
	Packages     int        `json:"packages,omitempty"`
	PkgEcosystem string     `json:"pkg_ecosystem,omitempty"`
	PackagesSeen *time.Time `json:"packages_seen,omitempty"`
}

type collectorVLAN struct {
	ID   int    `json:"id"`
	Name string `json:"name,omitempty"`
}

// IfaceDetail è un'interfaccia con indirizzi e VLAN.
type IfaceDetail struct {
	Name   string   `json:"name"`
	MAC    string   `json:"mac,omitempty"`
	Kind   string   `json:"kind,omitempty"`
	Parent string   `json:"parent,omitempty"`
	IPs    []string `json:"ips,omitempty"`
	VLANs  []string `json:"vlans,omitempty"` // "10 access", "20 tagged"
}

// ServiceRow è una porta vista aperta.
type ServiceRow struct {
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	State   string `json:"state"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	Address string `json:"address,omitempty"`
}

// DirRow è un oggetto di directory collegato.
type DirRow struct {
	Directory string `json:"directory"`
	DN        string `json:"dn"`
	OS        string `json:"os,omitempty"`
	Enabled   *bool  `json:"enabled,omitempty"`
}

// ChangeRow è una voce dello storico.
type ChangeRow struct {
	Field string    `json:"field"`
	Old   string    `json:"old,omitempty"`
	New   string    `json:"new,omitempty"`
	At    time.Time `json:"at"`
}

// GetAsset restituisce la scheda di un asset; ErrNotFound se non esiste.
func (s *Store) GetAsset(ctx context.Context, id string) (*AssetDetail, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, ErrNotFound
	}
	d := &AssetDetail{Interfaces: []IfaceDetail{}, Services: []ServiceRow{}, Links: []LinkRow{}, Directory: []DirRow{},
		FindingList: []FindingRow{}, Changes: []ChangeRow{}}
	var last any
	var hostedOn, hostedOnID, vmUUID, owner, notes sql.NullString
	var locked any
	err := s.DB.QueryRowContext(ctx, s.q(`SELECT `+textCol(s.D, "a.id")+`, a.display_name, a.kind, a.status, COALESCE(a.os_name, ''),
		a.last_seen, h.display_name, `+textCol(s.D, "h.id")+`, `+textCol(s.D, "a.vm_uuid")+`, a.owner, a.notes, a.name_locked
		FROM asset a LEFT JOIN asset h ON h.id = a.hosted_on WHERE a.id = ?`), id).
		Scan(&d.ID, &d.Name, &d.Kind, &d.Status, &d.OS, &last, &hostedOn, &hostedOnID, &vmUUID, &owner, &notes, &locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.LastSeen, _ = ScanTime(last)
	d.HostedOn, d.HostedOnID, d.VMUUID = hostedOn.String, hostedOnID.String, vmUUID.String
	d.Owner, d.Notes, d.NameLocked = owner.String, notes.String, truthy(locked)

	str := func(q string, args ...any) ([]string, error) {
		rows, err := s.DB.QueryContext(ctx, s.q(q), args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, rows.Err()
	}
	if d.Refs, err = str(`SELECT ref FROM asset_ref WHERE asset_id = ? ORDER BY ref`, id); err != nil {
		return nil, err
	}
	if d.Guests, err = str(`SELECT display_name FROM asset WHERE hosted_on = ? AND status <> ? ORDER BY display_name`, id, model.StatusRetired); err != nil {
		return nil, err
	}

	// Interfacce con padre, IP e VLAN.
	rows, err := s.DB.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "i.id")+`, COALESCE(i.name, ''), COALESCE(`+textCol(s.D, "i.mac")+`, ''),
		COALESCE(i.kind, ''), COALESCE(p.name, '') FROM interface i LEFT JOIN interface p ON p.id = i.parent_id
		WHERE i.asset_id = ? ORDER BY i.name`), id)
	if err != nil {
		return nil, err
	}
	pos := map[string]int{}
	for rows.Next() {
		var ifID string
		var f IfaceDetail
		if err := rows.Scan(&ifID, &f.Name, &f.MAC, &f.Kind, &f.Parent); err != nil {
			rows.Close()
			return nil, err
		}
		pos[ifID] = len(d.Interfaces)
		d.Interfaces = append(d.Interfaces, f)
	}
	rows.Close()
	// Gli indirizzi del riepilogo seguono le regole dell'inventario: niente
	// link-local, primario per primo. Le interfacce li mostrano tutti.
	var primaryIPs, otherIPs []string
	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "ip.interface_id")+`, `+s.D.AddrSelect("ip.address")+`, COALESCE(ip.prefix_len, 0), ip.is_primary, ip.scope
		FROM ip_address ip JOIN interface i ON i.id = ip.interface_id WHERE i.asset_id = ? ORDER BY ip.family, ip.address`), id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ifID, scope string
		var raw, primary any
		var plen int
		if err := rows.Scan(&ifID, &raw, &plen, &primary, &scope); err != nil {
			rows.Close()
			return nil, err
		}
		a, err := s.D.ScanAddr(raw)
		if err != nil {
			rows.Close()
			return nil, err
		}
		txt := a.String()
		if plen > 0 {
			txt = fmt.Sprintf("%s/%d", txt, plen)
		}
		if p, ok := pos[ifID]; ok {
			d.Interfaces[p].IPs = append(d.Interfaces[p].IPs, txt)
		}
		switch {
		case scope == string(ipaddr.ScopeLinkLocal):
		case truthy(primary):
			primaryIPs = append(primaryIPs, a.String())
		default:
			otherIPs = append(otherIPs, a.String())
		}
	}
	rows.Close()
	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "iv.interface_id")+`, iv.vlan_id, iv.mode FROM interface_vlan iv
		JOIN interface i ON i.id = iv.interface_id WHERE i.asset_id = ? ORDER BY iv.vlan_id`), id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ifID, mode string
		var v int
		if err := rows.Scan(&ifID, &v, &mode); err != nil {
			rows.Close()
			return nil, err
		}
		if p, ok := pos[ifID]; ok {
			d.Interfaces[p].VLANs = append(d.Interfaces[p].VLANs, fmt.Sprintf("%d %s", v, mode))
		}
	}
	rows.Close()

	// Servizi.
	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT sv.proto, sv.port, sv.state, COALESCE(sv.product, ''), COALESCE(sv.version, ''),
		`+s.D.AddrSelect("ip.address")+` FROM service sv LEFT JOIN ip_address ip ON ip.id = sv.ip_address_id
		WHERE sv.asset_id = ? ORDER BY sv.proto, sv.port`), id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var sv ServiceRow
		var raw any
		if err := rows.Scan(&sv.Proto, &sv.Port, &sv.State, &sv.Product, &sv.Version, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		if raw != nil {
			if a, err := s.D.ScanAddr(raw); err == nil {
				sv.Address = a.String()
			}
		}
		d.Services = append(d.Services, sv)
	}
	rows.Close()

	// Collegamenti L2 in entrambe le direzioni.
	links, err := s.ListLinks(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		if l.LocalID == id || l.RemoteID == id {
			d.Links = append(d.Links, l)
		}
	}

	// Directory.
	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT dr.name, o.dn, COALESCE(o.os_attr, ''), o.enabled FROM directory_object o
		JOIN directory dr ON dr.id = o.directory_id WHERE o.asset_id = ? ORDER BY dr.name`), id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r DirRow
		var en any
		if err := rows.Scan(&r.Directory, &r.DN, &r.OS, &en); err != nil {
			rows.Close()
			return nil, err
		}
		if en != nil {
			b := truthy(en)
			r.Enabled = &b
		}
		d.Directory = append(d.Directory, r)
	}
	rows.Close()

	// Incongruenze aperte (anche accettate) dell'asset e delle coppie di
	// possibili doppioni di cui fa parte.
	all, err := s.ListFindings(ctx, FindingFilter{State: FindingsActive})
	if err != nil {
		return nil, err
	}
	for _, f := range all {
		pair := strings.HasPrefix(f.Subject, "pair:") &&
			(strings.HasPrefix(f.Subject, "pair:"+id+",") || strings.HasSuffix(f.Subject, ","+id))
		if f.Subject == "asset:"+id || pair || strings.HasPrefix(f.Subject, "vuln:"+id+",") {
			d.FindingList = append(d.FindingList, f)
		}
	}
	d.Findings, d.Warnings = 0, 0
	for _, f := range d.FindingList {
		if f.Accepted {
			continue // come nell'inventario: si contano quelle non accettate
		}
		if f.Rule == RuleVulnerable {
			d.Vulns++
			if f.Severity == SeverityCritical {
				d.VulnsCritical++
			}
			continue
		}
		if !strings.HasPrefix(f.Subject, "asset:") {
			continue
		}
		d.Findings++
		if f.Severity == SeverityWarning || f.Severity == SeverityCritical {
			d.Warnings++
		}
	}
	d.IPs = append(primaryIPs, otherIPs...)

	var eco sql.NullString
	var pseen any
	if err := s.DB.QueryRowContext(ctx, s.q(`SELECT pkg_ecosystem, pkg_seen, (SELECT COUNT(*) FROM package WHERE asset_id = ?) FROM asset WHERE id = ?`), id, id).
		Scan(&eco, &pseen, &d.Packages); err != nil {
		return nil, err
	}
	d.PkgEcosystem = eco.String
	if pseen != nil {
		t, err := ScanTime(pseen)
		if err != nil {
			return nil, err
		}
		d.PackagesSeen = &t
	}

	// Storico dell'asset e delle sue interfacce (ultime 50 voci).
	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT c.field, COALESCE(c.old_value, ''), COALESCE(c.new_value, ''), c.changed_at FROM change_log c
		WHERE (c.entity_id = ? AND c.entity <> 'package') OR c.entity_id IN (SELECT id FROM interface WHERE asset_id = ?)
		ORDER BY c.changed_at DESC LIMIT 50`), id, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c ChangeRow
		var at any
		if err := rows.Scan(&c.Field, &c.Old, &c.New, &at); err != nil {
			rows.Close()
			return nil, err
		}
		c.At, _ = ScanTime(at)
		d.Changes = append(d.Changes, c)
	}
	rows.Close()

	// VLAN, VNI e MLAG dell'apparato.
	rows, err = s.DB.QueryContext(ctx, s.q(`SELECT vlan_id, COALESCE(name, '') FROM vlan WHERE asset_id = ? ORDER BY vlan_id`), id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v collectorVLAN
		if err := rows.Scan(&v.ID, &v.Name); err != nil {
			rows.Close()
			return nil, err
		}
		d.VLANs = append(d.VLANs, v)
	}
	rows.Close()
	vnis, err := s.ListVNIs(ctx)
	if err != nil {
		return nil, err
	}
	for _, v := range vnis {
		if v.DeviceID == id {
			d.VNIs = append(d.VNIs, v)
		}
	}
	var dom, peer, plink, state sql.NullString
	err = s.DB.QueryRowContext(ctx, s.q(`SELECT domain_id, peer_address, peer_link, state FROM mlag WHERE asset_id = ?`), id).Scan(&dom, &peer, &plink, &state)
	if err == nil {
		d.MLAG = map[string]string{"domain": dom.String, "peer": peer.String, "peer_link": plink.String, "state": state.String}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return d, nil
}

// MapNode è un nodo della mappa.
type MapNode struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Kind     string `json:"kind"`
	Status   string `json:"status"`
	IP       string `json:"ip,omitempty"`
	Findings int    `json:"findings"`
	Warnings int    `json:"warnings"`
}

// MapEdge è un arco della mappa: l2 (LLDP/CDP tra apparati), fdb (porta ->
// dispositivo), hosted (hypervisor -> VM).
type MapEdge struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Label  string `json:"label,omitempty"`
}

// MapGraph è il grafo della rete.
type MapGraph struct {
	Nodes     []MapNode `json:"nodes"`
	Edges     []MapEdge `json:"edges"`
	Truncated bool      `json:"truncated,omitempty"`
}

// MaxMapNodes limita la mappa a una dimensione che il browser disegna bene.
const MaxMapNodes = 2000

// Map costruisce il grafo. Gli apparati di rete e gli hypervisor ci sono
// sempre; gli altri asset se collegati. Con vlan > 0 restano solo gli asset
// che appartengono alla VLAN (porte, schede o reti) e gli archi tra loro.
func (s *Store) Map(ctx context.Context, vlan int, withVMs bool) (*MapGraph, error) {
	if vlan < 0 || vlan > 4094 {
		return nil, fmt.Errorf("VLAN non valida: %d", vlan)
	}
	assets, err := s.ListAssets(ctx, AssetFilter{})
	if err != nil {
		return nil, err
	}
	info := map[string]AssetRow{}
	for _, a := range assets {
		info[a.ID] = a
	}
	var inVLAN map[string]bool
	if vlan > 0 {
		inVLAN = map[string]bool{}
		for _, q := range []string{
			`SELECT DISTINCT ` + textCol(s.D, "i.asset_id") + ` FROM interface_vlan iv JOIN interface i ON i.id = iv.interface_id WHERE iv.vlan_id = ?`,
			`SELECT DISTINCT ` + textCol(s.D, "i.asset_id") + ` FROM ip_address ip JOIN interface i ON i.id = ip.interface_id
				JOIN network n ON n.id = ip.network_id WHERE n.vlan_id = ?`,
			`SELECT DISTINCT ` + textCol(s.D, "asset_id") + ` FROM vlan WHERE vlan_id = ?`,
		} {
			ids, err := s.strings(ctx, q, vlan)
			if err != nil {
				return nil, err
			}
			for _, id := range ids {
				inVLAN[id] = true
			}
		}
	}
	keep := func(id string) bool {
		_, ok := info[id]
		return ok && (inVLAN == nil || inVLAN[id])
	}

	g := &MapGraph{Nodes: []MapNode{}, Edges: []MapEdge{}}
	used := map[string]bool{}
	edgeSeen := map[string]bool{}
	addEdge := func(e MapEdge) {
		if edgeSeen[e.ID] || !keep(e.Source) || !keep(e.Target) || e.Source == e.Target {
			return
		}
		edgeSeen[e.ID] = true
		used[e.Source], used[e.Target] = true, true
		g.Edges = append(g.Edges, e)
	}
	links, err := s.ListLinks(ctx, "")
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		switch l.Method {
		case "fdb":
			if vlan > 0 && l.VLAN != 0 && l.VLAN != vlan {
				continue
			}
			label := l.LocalPort
			if l.VLAN > 0 {
				label = fmt.Sprintf("%s (VLAN %d)", l.LocalPort, l.VLAN)
			}
			addEdge(MapEdge{ID: "fdb:" + l.LocalID + ":" + l.RemoteID, Source: l.LocalID, Target: l.RemoteID, Kind: "fdb", Label: label})
		default: // lldp, cdp: un arco per coppia di porte, in qualunque direzione sia stato visto
			a, ap, b, bp := l.LocalID, l.LocalPort, l.RemoteID, l.RemotePort
			if b < a {
				a, ap, b, bp = b, bp, a, ap
			}
			addEdge(MapEdge{ID: "l2:" + a + ":" + ap + ":" + b + ":" + bp, Source: a, Target: b, Kind: "l2", Label: ap + " - " + bp})
		}
	}
	if withVMs {
		rows, err := s.DB.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, `+textCol(s.D, "hosted_on")+` FROM asset
			WHERE hosted_on IS NOT NULL AND status <> ?`), model.StatusRetired)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var vm, host string
			if err := rows.Scan(&vm, &host); err != nil {
				rows.Close()
				return nil, err
			}
			addEdge(MapEdge{ID: "hosted:" + vm, Source: host, Target: vm, Kind: "hosted"})
		}
		rows.Close()
	}
	for _, a := range assets {
		alwaysShown := a.Kind == string(model.KindNetDev) || a.Kind == string(model.KindHypervisor)
		if !keep(a.ID) || !(alwaysShown || used[a.ID]) {
			continue
		}
		n := MapNode{ID: a.ID, Label: a.Name, Kind: a.Kind, Status: a.Status, Findings: a.Findings, Warnings: a.Warnings}
		if len(a.IPs) > 0 {
			n.IP = a.IPs[0]
		}
		g.Nodes = append(g.Nodes, n)
	}
	if len(g.Nodes) > MaxMapNodes {
		g.Truncated = true
		g.Nodes = g.Nodes[:MaxMapNodes]
		present := map[string]bool{}
		for _, n := range g.Nodes {
			present[n.ID] = true
		}
		edges := g.Edges[:0]
		for _, e := range g.Edges {
			if present[e.Source] && present[e.Target] {
				edges = append(edges, e)
			}
		}
		g.Edges = edges
	}
	return g, nil
}

func (s *Store) strings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
