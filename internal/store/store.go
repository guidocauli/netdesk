// Package store gestisce la base dati di NetDesk su SQLite, MySQL/MariaDB
// e PostgreSQL con lo stesso schema logico.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"netdesk/internal/correlate"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

//go:embed migrations
var migrations embed.FS

// Store è la connessione alla base dati.
type Store struct {
	DB *sql.DB
	D  Dialect
	// Correlation sono le soglie usate dalla riconciliazione (zero = predefinite).
	Correlation correlate.Thresholds
	// Vulns decide quali vulnerabilità diventano incongruenze.
	Vulns VulnPolicy
}

func (s *Store) thresholds() correlate.Thresholds {
	if s.Correlation.Merge == 0 {
		t := correlate.DefaultThresholds
		t.ManualOnly = s.Correlation.ManualOnly
		return t
	}
	return s.Correlation
}

// Open apre la base dati indicata dalla DSN (vedi ParseDSN).
func Open(dsn string) (*Store, error) {
	d, driverDSN, err := ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open(d.Driver(), driverDSN)
	if err != nil {
		return nil, fmt.Errorf("apertura %s: %w", redact(dsn), err)
	}
	if d.Name() == "sqlite" {
		// SQLite: un solo scrittore.
		db.SetMaxOpenConns(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("connessione a %s: %w", redact(dsn), err)
	}
	return &Store{DB: db, D: d}, nil
}

// Close chiude la connessione.
func (s *Store) Close() error { return s.DB.Close() }

// Migrate porta lo schema all'ultima versione.
func (s *Store) Migrate() error {
	goose.SetBaseFS(migrations)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect(s.D.GooseDialect()); err != nil {
		return err
	}
	return goose.Up(s.DB, s.D.MigrationsDir())
}

// SchemaVersion restituisce la versione corrente dello schema.
func (s *Store) SchemaVersion() (int64, error) {
	goose.SetBaseFS(migrations)
	if err := goose.SetDialect(s.D.GooseDialect()); err != nil {
		return 0, err
	}
	return goose.GetDBVersion(s.DB)
}

// q riscrive i segnaposto "?" nel formato del dialetto.
func (s *Store) q(query string) string {
	if s.D.Ph(1) == "?" {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteString(s.D.Ph(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// NewID genera un identificativo.
func NewID() string { return uuid.NewString() }

// nullStr restituisce NULL per le stringhe vuote.
func nullStr(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func nullInt(v int) any {
	if v == 0 {
		return nil
	}
	return v
}

// InsertAsset inserisce un asset; ID, date e stato vuoti vengono compilati.
func (s *Store) InsertAsset(ctx context.Context, a *model.Asset) error {
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = NewID()
	}
	if a.Status == "" {
		a.Status = model.StatusActive
	}
	if a.FirstSeen.IsZero() {
		a.FirstSeen = now
	}
	if a.LastSeen.IsZero() {
		a.LastSeen = now
	}
	_, err := s.DB.ExecContext(ctx, s.q(`INSERT INTO asset
		(id, kind, display_name, vm_uuid, bios_uuid, serial, os_family, os_name, os_version,
		 vendor, model, owner, status, hosted_on, first_seen, last_seen)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
		a.ID, a.Kind, a.DisplayName, nullStr(a.VMUUID), nullStr(a.BIOSUUID), nullStr(a.Serial),
		nullStr(a.OSFamily), nullStr(a.OSName), nullStr(a.OSVersion), nullStr(a.Vendor),
		nullStr(a.Model), nullStr(a.Owner), a.Status, nullStr(a.HostedOn),
		s.D.TimeArg(a.FirstSeen), s.D.TimeArg(a.LastSeen))
	return err
}

// InsertInterface inserisce un'interfaccia.
func (s *Store) InsertInterface(ctx context.Context, i *model.Interface) error {
	if i.ID == "" {
		i.ID = NewID()
	}
	_, err := s.DB.ExecContext(ctx, s.q(`INSERT INTO interface
		(id, asset_id, name, mac, kind, vlan_id, mtu, oper_status) VALUES (?,?,?,?,?,?,?,?)`),
		i.ID, i.AssetID, nullStr(i.Name), nullStr(strings.ToLower(i.MAC)), nullStr(i.Kind),
		nullInt(i.VLANID), nullInt(i.MTU), nullStr(i.OperStatus))
	return err
}

// InsertNetwork inserisce una rete.
func (s *Store) InsertNetwork(ctx context.Context, n *model.Network) error {
	return s.insertNetwork(ctx, s.DB, n)
}

func (s *Store) insertNetwork(ctx context.Context, ex execer, n *model.Network) error {
	p, fam, err := ipaddr.ParsePrefix(n.CIDR)
	if err != nil {
		return err
	}
	if n.ID == "" {
		n.ID = NewID()
	}
	n.CIDR, n.Family = p.String(), fam
	if n.Origin == "" {
		n.Origin = model.OriginDeclared
	}
	if s.D.Name() == "postgres" {
		_, err = ex.ExecContext(ctx, s.q(`INSERT INTO network
			(id, cidr, family, vlan_id, vni, name, site, gateway, origin) VALUES (?,?,?,?,?,?,?,?,?)`),
			n.ID, n.CIDR, int(fam), nullInt(n.VLANID), nullInt(n.VNI), nullStr(n.Name), nullStr(n.Site), nullStr(n.Gateway), n.Origin)
		return err
	}
	start, end := ipaddr.Range(p)
	_, err = ex.ExecContext(ctx, s.q(`INSERT INTO network
		(id, cidr, net_start, net_end, family, vlan_id, vni, name, site, gateway, origin) VALUES (?,?,?,?,?,?,?,?,?,?,?)`),
		n.ID, n.CIDR, start, end, int(fam), nullInt(n.VLANID), nullInt(n.VNI), nullStr(n.Name), nullStr(n.Site), nullStr(n.Gateway), n.Origin)
	return err
}

// InsertIP inserisce un indirizzo su un'interfaccia. Va chiamato per ogni
// indirizzo dell'interfaccia: NetDesk non scarta nulla in raccolta.
func (s *Store) InsertIP(ctx context.Context, ip *model.IPAddress) error {
	now := time.Now().UTC()
	if ip.ID == "" {
		ip.ID = NewID()
	}
	if ip.FirstSeen.IsZero() {
		ip.FirstSeen = now
	}
	if ip.LastSeen.IsZero() {
		ip.LastSeen = now
	}
	ip.Family, ip.Scope, ip.AddressText = ip.Address.Family, ip.Address.Scope, ip.Address.String()
	_, err := s.DB.ExecContext(ctx, s.q(`INSERT INTO ip_address
		(id, interface_id, address, family, prefix_len, network_id, scope, is_primary, source, first_seen, last_seen)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`),
		ip.ID, ip.InterfaceID, s.D.AddrArg(ip.Address), int(ip.Family), nullInt(ip.PrefixLen),
		nullStr(ip.NetworkID), string(ip.Scope), s.D.Bool(ip.IsPrimary), ip.Source,
		s.D.TimeArg(ip.FirstSeen), s.D.TimeArg(ip.LastSeen))
	return err
}

// IPRow è una riga dell'elenco indirizzi.
type IPRow struct {
	AssetID   string        `json:"asset_id"`
	AssetName string        `json:"asset_name"`
	AssetKind string        `json:"asset_kind"`
	Interface string        `json:"interface"`
	MAC       string        `json:"mac,omitempty"`
	Address   string        `json:"address"`
	Family    ipaddr.Family `json:"family"`
	PrefixLen int           `json:"prefix_len,omitempty"`
	Scope     string        `json:"scope"`
	IsPrimary bool          `json:"is_primary"`
	Source    string        `json:"source"`
	LastSeen  time.Time     `json:"last_seen"`
}

// ListIPs restituisce gli indirizzi filtrati per famiglia, rete, ambito e
// tipo di asset. I link-local sono esclusi salvo richiesta esplicita.
func (s *Store) ListIPs(ctx context.Context, f model.IPFilter) ([]IPRow, error) {
	var where []string
	var args []any
	add := func(cond string, a ...any) {
		where = append(where, cond)
		args = append(args, a...)
	}
	if f.Family != 0 {
		add("ip.family = ?", int(f.Family))
	}
	if f.Scope != "" {
		add("ip.scope = ?", string(f.Scope))
	} else if !f.IncludeLinkLocal {
		add("ip.scope <> ?", string(ipaddr.ScopeLinkLocal))
	}
	if f.AssetKind != "" {
		add("a.kind = ?", string(f.AssetKind))
	}
	if f.VLAN != 0 {
		if f.VLAN < 1 || f.VLAN > 4094 {
			return nil, fmt.Errorf("VLAN non valida: %d", f.VLAN)
		}
		add(`(ip.network_id IN (SELECT id FROM network WHERE vlan_id = ?) OR EXISTS (SELECT 1 FROM interface_vlan iv
			WHERE iv.interface_id = i.id AND iv.vlan_id = ? AND iv.mode IN ('access', 'native')))`, f.VLAN, f.VLAN)
	}
	query := `SELECT a.id, a.display_name, a.kind, COALESCE(i.name, ''), COALESCE(` + macText(s.D) + `, ''),
		` + s.D.AddrSelect("ip.address") + `, ip.family, COALESCE(ip.prefix_len, 0), ip.scope,
		ip.is_primary, ip.source, ip.last_seen
		FROM ip_address ip
		JOIN interface i ON i.id = ip.interface_id
		JOIN asset a ON a.id = i.asset_id`
	// Rete: per PostgreSQL l'operatore << con segnaposto numerati, per gli
	// altri un intervallo di byte; si aggiunge dopo la riscrittura dei "?".
	var netCond string
	var netArgs []any
	if f.Network != "" {
		p, _, err := ipaddr.ParsePrefix(f.Network)
		if err != nil {
			return nil, err
		}
		netCond, netArgs = s.D.InNetwork("ip.address", p, len(args)+1)
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query = s.q(query)
	if netCond != "" {
		if len(where) > 0 {
			query += " AND " + netCond
		} else {
			query += " WHERE " + netCond
		}
		args = append(args, netArgs...)
	}
	query += " ORDER BY a.display_name, ip.family, ip.address"
	if f.Limit > 0 {
		query += fmt.Sprintf(" LIMIT %d", f.Limit)
	}

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IPRow
	for rows.Next() {
		var r IPRow
		var addr, last any
		var fam int
		var primary any
		if err := rows.Scan(&r.AssetID, &r.AssetName, &r.AssetKind, &r.Interface, &r.MAC,
			&addr, &fam, &r.PrefixLen, &r.Scope, &primary, &r.Source, &last); err != nil {
			return nil, err
		}
		a, err := s.D.ScanAddr(addr)
		if err != nil {
			return nil, err
		}
		r.Address, r.Family = a.String(), ipaddr.Family(fam)
		r.IsPrimary = truthy(primary)
		if r.LastSeen, err = ScanTime(last); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func macText(d Dialect) string { return textCol(d, "i.mac") }

// textCol legge come testo una colonna di tipo nativo (uuid, macaddr, inet in
// PostgreSQL), così COALESCE(col, ”) è valido in tutti i dialetti.
func textCol(d Dialect, col string) string {
	if d.Name() == "postgres" {
		return col + "::text"
	}
	return col
}

func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case int64:
		return t != 0
	case int:
		return t != 0
	case []byte:
		return len(t) > 0 && t[0] != '0'
	}
	return false
}

// PruneObservations cancella le osservazioni grezze più vecchie di days giorni.
// change_log e finding non vengono toccati.
func (s *Store) PruneObservations(ctx context.Context, days int) (int64, error) {
	if days <= 0 {
		return 0, fmt.Errorf("retention non valida: %d giorni", days)
	}
	cut := time.Now().UTC().AddDate(0, 0, -days)
	res, err := s.DB.ExecContext(ctx, s.q(`DELETE FROM observation WHERE observed_at < ?`), s.D.TimeArg(cut))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// EnsureNetwork inserisce la rete se non esiste già; restituisce true se l'ha creata.
// Una rete esistente non viene modificata: la dichiarazione manuale prevale.
func (s *Store) EnsureNetwork(ctx context.Context, n *model.Network) (bool, error) {
	return s.ensureNetwork(ctx, s.DB, n)
}

func (s *Store) ensureNetwork(ctx context.Context, ex execer, n *model.Network) (bool, error) {
	p, _, err := ipaddr.ParsePrefix(n.CIDR)
	if err != nil {
		return false, err
	}
	cast := ""
	if s.D.Name() == "postgres" {
		cast = "::cidr"
	}
	var id string
	err = ex.QueryRowContext(ctx, s.q(`SELECT id FROM network WHERE cidr = ?`+cast), p.String()).Scan(&id)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	return true, s.insertNetwork(ctx, ex, n)
}

// LatestSchema è la versione più recente dello schema (l'ultima migrazione).
func LatestSchema() int64 {
	entries, err := migrations.ReadDir("migrations/postgres")
	if err != nil {
		return 0
	}
	var max int64
	for _, e := range entries {
		var n int64
		if _, err := fmt.Sscanf(e.Name(), "%d_", &n); err == nil && n > max {
			max = n
		}
	}
	return max
}

// Counts conta asset, indirizzi IP e scansioni (stato del database).
func (s *Store) Counts(ctx context.Context) (assets, ips, scans int, err error) {
	for _, x := range []struct {
		q string
		n *int
	}{{`SELECT COUNT(*) FROM asset`, &assets}, {`SELECT COUNT(*) FROM ip_address`, &ips}, {`SELECT COUNT(*) FROM scan`, &scans}} {
		if err = s.DB.QueryRowContext(ctx, x.q).Scan(x.n); err != nil {
			return
		}
	}
	return
}
