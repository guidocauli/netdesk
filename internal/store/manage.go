package store

// Funzioni di gestione: modifiche manuali agli asset, unione e separazione,
// decisioni di correlazione, accettazione del rischio, reti dichiarate a mano.
// Ogni azione è registrata in action_log, anche quando fallisce, perché il
// registro è un'evidenza (ISO 27001 A.8.15/A.5.9).
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
)

// ErrInvalid segnala una richiesta di gestione non valida (messaggio per l'utente).
type ErrInvalid struct{ Msg string }

func (e *ErrInvalid) Error() string { return e.Msg }

func invalid(format string, a ...any) error { return &ErrInvalid{Msg: fmt.Sprintf(format, a...)} }

// IsInvalid dice se err è un errore di validazione (da mostrare così com'è).
func IsInvalid(err error) bool {
	var e *ErrInvalid
	return errors.As(err, &e)
}

// Limiti dei campi modificabili a mano.
const (
	maxNameLen  = 255
	maxOwnerLen = 255
	maxNoteLen  = 4000
	maxActorLen = 128
)

// Azioni registrate.
const (
	ActAssetEdit       = "asset.edit"
	ActAssetConfirm    = "asset.confirm"
	ActAssetRetire     = "asset.retire"
	ActAssetReactivate = "asset.reactivate"
	ActAssetMerge      = "asset.merge"
	ActAssetAutoMerge  = "asset.automerge"
	ActAssetSplit      = "asset.split"
	ActDistinct        = "correlation.distinct"
	ActFindingAck      = "finding.accept"
	ActFindingUnack    = "finding.unaccept"
	ActNetworkAdd      = "network.add"
	ActNetworkEdit     = "network.edit"
	ActNetworkDelete   = "network.delete"
)

// OriginManual è l'origine delle reti create dalla gestione (GUI, CLI, API).
const OriginManual model.NetworkOrigin = "manual"

// cleanText toglie i caratteri di controllo (tranne a capo e tab nelle note)
// e gli spazi ai lati, e controlla la lunghezza.
func cleanText(field, s string, max int, multiline bool) (string, error) {
	if !utf8.ValidString(s) {
		return "", invalid("%s: testo non valido (UTF-8)", field)
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			if multiline {
				return r
			}
			return ' '
		}
		if r == '\r' {
			return -1
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > max {
		return "", invalid("%s: al massimo %d caratteri", field, max)
	}
	return s, nil
}

func validKind(k string) bool {
	switch model.AssetKind(k) {
	case model.KindPhysical, model.KindVM, model.KindContainer, model.KindNetDev, model.KindHypervisor, model.KindUnknown:
		return true
	}
	return false
}

// manage esegue f in una transazione e registra l'azione. In caso di errore
// la transazione è annullata e il tentativo registrato a parte.
func (s *Store) manage(ctx context.Context, actor, action, target string, req any, f func(tx *sql.Tx) error) error {
	actor, _ = cleanText("attore", actor, maxActorLen, false)
	if actor == "" {
		actor = "sconosciuto"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	err = f(tx)
	if err == nil {
		if err = s.logAction(ctx, tx, actor, action, target, req, "ok"); err == nil {
			return tx.Commit()
		}
	}
	tx.Rollback()
	result := "errore: " + err.Error()
	if len(result) > 1000 {
		result = result[:1000]
	}
	s.logAction(ctx, s.DB, actor, action, target, req, result)
	return err
}

func (s *Store) logAction(ctx context.Context, ex execer, actor, action, target string, req any, result string) error {
	var reqJSON any
	if req != nil {
		b, err := json.Marshal(req)
		if err != nil {
			return err
		}
		// PostgreSQL rifiuta \u0000 nei JSONB: un NUL incollato dall'utente
		// farebbe fallire l'azione intera. Nel registro diventa U+FFFD.
		reqJSON = strings.ReplaceAll(string(b), `\u0000`, `\ufffd`)
	}
	_, err := ex.ExecContext(ctx, s.q(`INSERT INTO action_log (actor, action, target_ref, request, result, at) VALUES (?,?,?,?,?,?)`),
		actor, action, target, reqJSON, result, s.D.TimeArg(time.Now().UTC()))
	return err
}

// assetInfo sono i campi di un asset che servono alla gestione.
type assetInfo struct {
	id, kind, name, status string
	hostedOn               string
	firstSeen, lastSeen    time.Time
	locked                 bool
}

func (s *Store) loadAsset(ctx context.Context, ex execer, id string) (*assetInfo, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, ErrNotFound
	}
	a := &assetInfo{}
	var hosted sql.NullString
	var first, last, locked any
	err := ex.QueryRowContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, kind, display_name, status, `+textCol(s.D, "hosted_on")+`,
		first_seen, last_seen, name_locked FROM asset WHERE id = ?`), id).
		Scan(&a.id, &a.kind, &a.name, &a.status, &hosted, &first, &last, &locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	a.hostedOn = hosted.String
	a.firstSeen, _ = ScanTime(first)
	a.lastSeen, _ = ScanTime(last)
	a.locked = truthy(locked)
	return a, nil
}

func (s *Store) manualChange(ctx context.Context, ex execer, assetID, field, old, new string, now time.Time) error {
	_, err := ex.ExecContext(ctx, s.q(`INSERT INTO change_log (entity, entity_id, field, old_value, new_value, changed_at)
		VALUES (?,?,?,?,?,?)`), "asset", assetID, field, nullStr(old), nullStr(new), s.D.TimeArg(now))
	return err
}

// ---------- Modifica, conferma, ritiro ----------

// AssetPatch sono i campi modificabili a mano; nil = invariato.
type AssetPatch struct {
	Name       *string `json:"name,omitempty"`
	NameLocked *bool   `json:"name_locked,omitempty"`
	Owner      *string `json:"owner,omitempty"`
	Notes      *string `json:"notes,omitempty"`
	Kind       *string `json:"kind,omitempty"`
}

// UpdateAsset applica le modifiche manuali. Un nome cambiato a mano viene
// bloccato contro le scansioni, salvo NameLocked esplicito a false.
func (s *Store) UpdateAsset(ctx context.Context, id string, p AssetPatch, actor string) error {
	return s.manage(ctx, actor, ActAssetEdit, "asset:"+id, p, func(tx *sql.Tx) error {
		a, err := s.loadAsset(ctx, tx, id)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		var sets []string
		var args []any
		change := func(field, old, new string) error { return s.manualChange(ctx, tx, id, field, old, new, now) }
		if p.Name != nil {
			n, err := cleanText("nome", *p.Name, maxNameLen, false)
			if err != nil {
				return err
			}
			if n == "" {
				return invalid("il nome non può essere vuoto")
			}
			if n != a.name {
				sets, args = append(sets, "display_name = ?"), append(args, n)
				if err := change("display_name", a.name, n); err != nil {
					return err
				}
				if p.NameLocked == nil {
					t := true
					p.NameLocked = &t
				}
			}
		}
		if p.NameLocked != nil && *p.NameLocked != a.locked {
			sets, args = append(sets, "name_locked = ?"), append(args, s.D.Bool(*p.NameLocked))
			if err := change("name_locked", fmt.Sprint(a.locked), fmt.Sprint(*p.NameLocked)); err != nil {
				return err
			}
		}
		var oldOwner, oldNotes sql.NullString
		if err := tx.QueryRowContext(ctx, s.q(`SELECT owner, notes FROM asset WHERE id = ?`), id).Scan(&oldOwner, &oldNotes); err != nil {
			return err
		}
		if p.Owner != nil {
			o, err := cleanText("proprietario", *p.Owner, maxOwnerLen, false)
			if err != nil {
				return err
			}
			if o != oldOwner.String {
				sets, args = append(sets, "owner = ?"), append(args, nullStr(o))
				if err := change("owner", oldOwner.String, o); err != nil {
					return err
				}
			}
		}
		if p.Notes != nil {
			n, err := cleanText("note", *p.Notes, maxNoteLen, true)
			if err != nil {
				return err
			}
			if n != oldNotes.String {
				sets, args = append(sets, "notes = ?"), append(args, nullStr(n))
				if err := change("notes", oldNotes.String, n); err != nil {
					return err
				}
			}
		}
		if p.Kind != nil {
			if !validKind(*p.Kind) {
				return invalid("tipo %q non valido", *p.Kind)
			}
			if *p.Kind != a.kind {
				sets, args = append(sets, "kind = ?"), append(args, *p.Kind)
				if err := change("kind", a.kind, *p.Kind); err != nil {
					return err
				}
			}
		}
		if len(sets) == 0 {
			return nil
		}
		_, err = tx.ExecContext(ctx, s.q(`UPDATE asset SET `+strings.Join(sets, ", ")+` WHERE id = ?`), append(args, id)...)
		return err
	})
}

// ConfirmAsset conferma un asset provvisorio: diventa attivo, con il tipo e
// il nome indicati (vuoti = invariati). Le scansioni lo riconosceranno.
func (s *Store) ConfirmAsset(ctx context.Context, id, kind, name, actor string) error {
	req := map[string]string{"kind": kind, "name": name}
	return s.manage(ctx, actor, ActAssetConfirm, "asset:"+id, req, func(tx *sql.Tx) error {
		a, err := s.loadAsset(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.status != string(model.StatusProvisional) {
			return invalid("l'asset non è provvisorio (stato %s)", a.status)
		}
		if kind == "" {
			kind = a.kind
		}
		if !validKind(kind) {
			return invalid("tipo %q non valido", kind)
		}
		n, err := cleanText("nome", name, maxNameLen, false)
		if err != nil {
			return err
		}
		locked := a.locked
		if n == "" {
			n = a.name
		} else if n != a.name {
			locked = true
		}
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET status = ?, kind = ?, display_name = ?, name_locked = ? WHERE id = ?`),
			model.StatusActive, kind, n, s.D.Bool(locked), id); err != nil {
			return err
		}
		for _, c := range [][3]string{{"status", a.status, string(model.StatusActive)}, {"kind", a.kind, kind}, {"display_name", a.name, n}} {
			if c[1] != c[2] {
				if err := s.manualChange(ctx, tx, id, c[0], c[1], c[2], now); err != nil {
					return err
				}
			}
		}
		return s.closeFindings(ctx, tx, "asset:"+id, RuleProvisional, now)
	})
}

// RetireAsset ritira un asset (dismesso): resta nello storico ma esce dalle viste.
func (s *Store) RetireAsset(ctx context.Context, id, actor string) error {
	return s.manage(ctx, actor, ActAssetRetire, "asset:"+id, nil, func(tx *sql.Tx) error {
		a, err := s.loadAsset(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.status == string(model.StatusRetired) {
			return invalid("l'asset è già ritirato")
		}
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET status = ? WHERE id = ?`), model.StatusRetired, id); err != nil {
			return err
		}
		if err := s.manualChange(ctx, tx, id, "status", a.status, string(model.StatusRetired), now); err != nil {
			return err
		}
		// Le sue incongruenze non hanno più senso; se torna, la riconciliazione le riapre.
		if err := s.closeVulnFindings(ctx, tx, id, now); err != nil {
			return err
		}
		return s.closeFindings(ctx, tx, "asset:"+id, "", now)
	})
}

// ReactivateAsset riporta attivo un asset ritirato o non più visto. Se le
// sorgenti continuano a non vederlo, la riconciliazione lo segnerà di nuovo.
func (s *Store) ReactivateAsset(ctx context.Context, id, actor string) error {
	return s.manage(ctx, actor, ActAssetReactivate, "asset:"+id, nil, func(tx *sql.Tx) error {
		a, err := s.loadAsset(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.status == string(model.StatusActive) {
			return invalid("l'asset è già attivo")
		}
		if a.status == string(model.StatusProvisional) {
			return invalid("un asset provvisorio si conferma, non si riattiva")
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset SET status = ? WHERE id = ?`), model.StatusActive, id); err != nil {
			return err
		}
		return s.manualChange(ctx, tx, id, "status", a.status, string(model.StatusActive), time.Now().UTC())
	})
}

// closeFindings chiude i finding aperti di un soggetto (rule vuota = tutti).
func (s *Store) closeFindings(ctx context.Context, ex execer, subject, rule string, now time.Time) error {
	q := `UPDATE finding SET closed_at = ? WHERE closed_at IS NULL AND subject_ref = ?`
	args := []any{s.D.TimeArg(now), subject}
	if rule != "" {
		q += ` AND rule = ?`
		args = append(args, rule)
	}
	_, err := ex.ExecContext(ctx, s.q(q), args...)
	return err
}

// ---------- Unione e separazione ----------

// MergeAssets unisce src in dst: riferimenti, interfacce (accorpando quelle
// uguali), indirizzi, servizi, VLAN, VNI, MLAG, directory, storico. src sparisce.
// Le scansioni successive aggiornano dst, perché i riferimenti di src sono suoi.
func (s *Store) MergeAssets(ctx context.Context, src, dst, actor string) error {
	req := map[string]string{"source": src, "into": dst}
	return s.manage(ctx, actor, ActAssetMerge, "asset:"+dst, req, func(tx *sql.Tx) error {
		return s.mergeTx(ctx, tx, src, dst, time.Now().UTC())
	})
}

type ifaceInfo struct {
	id, name, mac, kind string
}

func (s *Store) loadIfaces(ctx context.Context, tx *sql.Tx, assetID string) ([]ifaceInfo, error) {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, COALESCE(name, ''), COALESCE(`+textCol(s.D, "mac")+`, ''), COALESCE(kind, '')
		FROM interface WHERE asset_id = ? ORDER BY id`), assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ifaceInfo
	for rows.Next() {
		var f ifaceInfo
		if err := rows.Scan(&f.id, &f.name, &f.mac, &f.kind); err != nil {
			return nil, err
		}
		f.mac = strings.ToLower(f.mac)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) mergeTx(ctx context.Context, tx *sql.Tx, src, dst string, now time.Time) error {
	if src == dst {
		return invalid("un asset non si unisce con sé stesso")
	}
	a, err := s.loadAsset(ctx, tx, src)
	if err != nil {
		return fmt.Errorf("asset da unire: %w", err)
	}
	b, err := s.loadAsset(ctx, tx, dst)
	if err != nil {
		return fmt.Errorf("asset di destinazione: %w", err)
	}
	if a.status == string(model.StatusRetired) || b.status == string(model.StatusRetired) {
		return invalid("un asset ritirato non si unisce: riattivarlo prima")
	}
	if a.hostedOn == dst || b.hostedOn == src {
		return invalid("%s è ospitato su %s: sono due macchine diverse", a.name, b.name)
	}
	ex := func(q string, args ...any) error {
		_, err := tx.ExecContext(ctx, s.q(q), args...)
		return err
	}

	// Interfacce: quelle che descrivono la stessa scheda si accorpano.
	sif, err := s.loadIfaces(ctx, tx, src)
	if err != nil {
		return err
	}
	dif, err := s.loadIfaces(ctx, tx, dst)
	if err != nil {
		return err
	}
	byName := map[string]ifaceInfo{}
	byMAC := map[string][]ifaceInfo{}
	for _, f := range dif {
		if f.name != "" {
			byName[strings.ToLower(f.name)] = f
		}
		if f.mac != "" {
			byMAC[f.mac] = append(byMAC[f.mac], f)
		}
	}
	netdev := a.kind == string(model.KindNetDev) || b.kind == string(model.KindNetDev)
	for _, f := range sif {
		var match *ifaceInfo
		if t, ok := byName[strings.ToLower(f.name)]; ok && f.name != "" {
			match = &t
		} else if !netdev && f.mac != "" && len(byMAC[f.mac]) == 1 {
			// Sugli apparati di rete molte porte hanno lo stesso MAC: lì conta il nome.
			t := byMAC[f.mac][0]
			match = &t
		}
		if match == nil {
			if err := ex(`UPDATE interface SET asset_id = ? WHERE id = ?`, dst, f.id); err != nil {
				return err
			}
			continue
		}
		if err := s.mergeIface(ctx, tx, f, *match); err != nil {
			return err
		}
	}

	// Servizi, poi i doppioni (stesso protocollo, porta e indirizzo).
	if err := ex(`UPDATE service SET asset_id = ? WHERE asset_id = ?`, dst, src); err != nil {
		return err
	}
	if err := s.dedupeServices(ctx, tx, dst); err != nil {
		return err
	}
	// VLAN, VNI e MLAG definiti sull'apparato: le righe già presenti su dst vincono.
	for _, t := range []struct{ table, key string }{{"vlan", "vlan_id"}, {"vxlan_vni", "vni"}} {
		if err := ex(`DELETE FROM `+t.table+` WHERE asset_id = ? AND `+t.key+` IN (SELECT `+t.key+` FROM (SELECT `+t.key+` FROM `+t.table+` WHERE asset_id = ?) x)`, src, dst); err != nil {
			return err
		}
		if err := ex(`UPDATE `+t.table+` SET asset_id = ? WHERE asset_id = ?`, dst, src); err != nil {
			return err
		}
	}
	var hasMLAG int
	if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM mlag WHERE asset_id = ?`), dst).Scan(&hasMLAG); err != nil {
		return err
	}
	if hasMLAG > 0 {
		err = ex(`DELETE FROM mlag WHERE asset_id = ?`, src)
	} else {
		err = ex(`UPDATE mlag SET asset_id = ? WHERE asset_id = ?`, dst, src)
	}
	if err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE directory_object SET asset_id = ? WHERE asset_id = ?`,
		`UPDATE asset SET hosted_on = ? WHERE hosted_on = ?`,
		`UPDATE asset_ref SET asset_id = ? WHERE asset_id = ?`,
		`UPDATE change_log SET entity_id = ? WHERE entity = 'asset' AND entity_id = ?`,
	} {
		if err := ex(q, dst, src); err != nil {
			return err
		}
	}
	// Campi descrittivi: dst tiene i suoi, prende da src quelli che mancano.
	var vmUUID, biosUUID, serial, osFam, osName, osVer, vendor, mdl, owner, notes, hosted sql.NullString
	if err := tx.QueryRowContext(ctx, s.q(`SELECT `+textCol(s.D, "vm_uuid")+`, `+textCol(s.D, "bios_uuid")+`, serial, os_family, os_name, os_version,
		vendor, model, owner, notes, `+textCol(s.D, "hosted_on")+` FROM asset WHERE id = ?`), src).
		Scan(&vmUUID, &biosUUID, &serial, &osFam, &osName, &osVer, &vendor, &mdl, &owner, &notes, &hosted); err != nil {
		return err
	}
	ns := func(v sql.NullString) any { return nullStr(v.String) }
	if err := ex(`UPDATE asset SET vm_uuid = COALESCE(vm_uuid, ?), bios_uuid = COALESCE(bios_uuid, ?), serial = COALESCE(serial, ?),
		os_family = COALESCE(os_family, ?), os_name = COALESCE(os_name, ?), os_version = COALESCE(os_version, ?),
		vendor = COALESCE(vendor, ?), model = COALESCE(model, ?), owner = COALESCE(owner, ?), notes = COALESCE(notes, ?),
		hosted_on = COALESCE(hosted_on, ?) WHERE id = ?`,
		ns(vmUUID), ns(biosUUID), ns(serial), ns(osFam), ns(osName), ns(osVer), ns(vendor), ns(mdl), ns(owner), ns(notes), ns(hosted), dst); err != nil {
		return err
	}
	first, last := b.firstSeen, b.lastSeen
	if a.firstSeen.Before(first) {
		first = a.firstSeen
	}
	if a.lastSeen.After(last) {
		last = a.lastSeen
	}
	status, kind, name, locked := b.status, b.kind, b.name, b.locked
	// Un provvisorio che assorbe un asset noto ne prende l'identità.
	if b.status == string(model.StatusProvisional) && a.status != string(model.StatusProvisional) {
		status, kind = a.status, a.kind
		if !b.locked {
			name, locked = a.name, a.locked
		}
	}
	if kind == string(model.KindUnknown) && a.kind != string(model.KindUnknown) {
		kind = a.kind
	}
	if status == string(model.StatusStale) && a.status == string(model.StatusActive) {
		status = a.status
	}
	if err := ex(`UPDATE asset SET first_seen = ?, last_seen = ?, status = ?, kind = ?, display_name = ?, name_locked = ? WHERE id = ?`,
		s.D.TimeArg(first), s.D.TimeArg(last), status, kind, name, s.D.Bool(locked), dst); err != nil {
		return err
	}
	if err := s.manualChange(ctx, tx, dst, "merged", "", a.name+" ("+src+")", now); err != nil {
		return err
	}
	if err := s.mergePackages(ctx, tx, src, dst, now); err != nil {
		return err
	}
	// Incongruenze di src: chiuse (la riconciliazione le riapre su dst se servono).
	if err := s.closeFindings(ctx, tx, "asset:"+src, "", now); err != nil {
		return err
	}
	if err := ex(`UPDATE finding SET closed_at = ? WHERE closed_at IS NULL AND rule = ? AND (subject_ref LIKE ? OR subject_ref LIKE ?)`,
		s.D.TimeArg(now), RuleDuplicate, "pair:"+src+",%", "pair:%,"+src); err != nil {
		return err
	}
	return ex(`DELETE FROM asset WHERE id = ?`, src)
}

// mergeIface accorpa l'interfaccia f (che sparisce) in t.
func (s *Store) mergeIface(ctx context.Context, tx *sql.Tx, f, t ifaceInfo) error {
	ex := func(q string, args ...any) error {
		_, err := tx.ExecContext(ctx, s.q(q), args...)
		return err
	}
	// Indirizzi: quelli già presenti su t restano, i servizi puntano a quelli.
	have := map[string]string{} // indirizzo -> id su t
	rows, err := tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, `+s.D.AddrSelect("address")+` FROM ip_address WHERE interface_id = ?`), t.id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		var raw any
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		if a, err := s.D.ScanAddr(raw); err == nil {
			have[a.String()] = id
		}
	}
	rows.Close()
	type ipr struct {
		id   string
		addr string
	}
	var mine []ipr
	rows, err = tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, `+s.D.AddrSelect("address")+` FROM ip_address WHERE interface_id = ?`), f.id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		var raw any
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		a, err := s.D.ScanAddr(raw)
		if err != nil {
			rows.Close()
			return err
		}
		mine = append(mine, ipr{id, a.String()})
	}
	rows.Close()
	for _, ip := range mine {
		if other, ok := have[ip.addr]; ok {
			if err := ex(`UPDATE service SET ip_address_id = ? WHERE ip_address_id = ?`, other, ip.id); err != nil {
				return err
			}
			if err := ex(`DELETE FROM ip_address WHERE id = ?`, ip.id); err != nil {
				return err
			}
			continue
		}
		if err := ex(`UPDATE ip_address SET interface_id = ? WHERE id = ?`, t.id, ip.id); err != nil {
			return err
		}
	}
	// VLAN della porta: quelle di t vincono.
	if err := ex(`DELETE FROM interface_vlan WHERE interface_id = ? AND vlan_id IN (SELECT vlan_id FROM (SELECT vlan_id FROM interface_vlan WHERE interface_id = ?) x)`, f.id, t.id); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE interface_vlan SET interface_id = ? WHERE interface_id = ?`,
		`UPDATE link_l2 SET local_interface_id = ? WHERE local_interface_id = ?`,
		`UPDATE link_l2 SET remote_interface_id = ? WHERE remote_interface_id = ?`,
		`UPDATE interface SET parent_id = ? WHERE parent_id = ?`,
	} {
		if err := ex(q, t.id, f.id); err != nil {
			return err
		}
	}
	// Un collegamento fra le due interfacce ora unite sarebbe un anello.
	if err := ex(`DELETE FROM link_l2 WHERE local_interface_id = remote_interface_id`); err != nil {
		return err
	}
	if t.mac == "" && f.mac != "" {
		if err := ex(`UPDATE interface SET mac = ? WHERE id = ?`, f.mac, t.id); err != nil {
			return err
		}
	}
	if t.name == "" && f.name != "" {
		if err := ex(`UPDATE interface SET name = ? WHERE id = ?`, f.name, t.id); err != nil {
			return err
		}
	}
	if t.kind == "" && f.kind != "" {
		if err := ex(`UPDATE interface SET kind = ? WHERE id = ?`, f.kind, t.id); err != nil {
			return err
		}
	}
	return ex(`DELETE FROM interface WHERE id = ?`, f.id)
}

func (s *Store) dedupeServices(ctx context.Context, tx *sql.Tx, assetID string) error {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT `+textCol(s.D, "id")+`, proto, port, COALESCE(`+textCol(s.D, "ip_address_id")+`, ''), last_seen
		FROM service WHERE asset_id = ?`), assetID)
	if err != nil {
		return err
	}
	type svc struct {
		id, key string
		last    time.Time
	}
	var all []svc
	for rows.Next() {
		var v svc
		var proto, ipID string
		var port int
		var last any
		if err := rows.Scan(&v.id, &proto, &port, &ipID, &last); err != nil {
			rows.Close()
			return err
		}
		v.last, _ = ScanTime(last)
		v.key = fmt.Sprintf("%s/%d/%s", proto, port, ipID)
		all = append(all, v)
	}
	rows.Close()
	sort.SliceStable(all, func(i, j int) bool { return all[i].last.After(all[j].last) })
	seen := map[string]bool{}
	for _, v := range all {
		if seen[v.key] {
			if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM service WHERE id = ?`), v.id); err != nil {
				return err
			}
			continue
		}
		seen[v.key] = true
	}
	return nil
}

// SplitRef stacca un riferimento di sorgente da un asset e ne fa un asset a
// sé, per correggere un'unione sbagliata. Gli indirizzi portati da quella
// sorgente lo seguono (se nessun altro riferimento dell'asset viene dallo
// stesso collettore); il resto arriva alla scansione successiva. I due asset
// restano marcati come distinti.
func (s *Store) SplitRef(ctx context.Context, assetID, ref, actor string) (string, error) {
	var newID string
	req := map[string]string{"ref": ref}
	err := s.manage(ctx, actor, ActAssetSplit, "asset:"+assetID, req, func(tx *sql.Tx) error {
		a, err := s.loadAsset(ctx, tx, assetID)
		if err != nil {
			return err
		}
		refs, err := s.assetRefs(ctx, tx, assetID)
		if err != nil {
			return err
		}
		collector, ok := refs[ref]
		if !ok {
			return invalid("il riferimento %q non appartiene all'asset", ref)
		}
		if len(refs) < 2 {
			return invalid("l'asset ha un solo riferimento: non c'è nulla da separare")
		}
		now := time.Now().UTC()
		newID = NewID()
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO asset (id, kind, display_name, status, first_seen, last_seen)
			VALUES (?,?,?,?,?,?)`), newID, a.kind, a.name, model.StatusActive, s.D.TimeArg(now), s.D.TimeArg(a.lastSeen)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE asset_ref SET asset_id = ? WHERE ref = ?`), newID, ref); err != nil {
			return err
		}
		sameCollector := 0
		for r, c := range refs {
			if r != ref && c == collector {
				sameCollector++
			}
		}
		if sameCollector == 0 {
			if err := s.moveSourceIPs(ctx, tx, assetID, newID, collector); err != nil {
				return err
			}
		}
		if err := s.splitPackages(ctx, tx, assetID, newID, ref); err != nil {
			return err
		}
		for r := range refs {
			if r != ref {
				if err := s.putOverride(ctx, tx, ref, r, "distinct", actor, now); err != nil {
					return err
				}
			}
		}
		if err := s.manualChange(ctx, tx, assetID, "split", ref, newID, now); err != nil {
			return err
		}
		return s.manualChange(ctx, tx, newID, "split_from", "", a.name+" ("+assetID+")", now)
	})
	return newID, err
}

func (s *Store) assetRefs(ctx context.Context, tx *sql.Tx, assetID string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT ref, collector FROM asset_ref WHERE asset_id = ?`), assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var r, c string
		if err := rows.Scan(&r, &c); err != nil {
			return nil, err
		}
		out[r] = c
	}
	return out, rows.Err()
}

// moveSourceIPs sposta su to gli indirizzi registrati da collector su from,
// ricreando le interfacce che li portano.
func (s *Store) moveSourceIPs(ctx context.Context, tx *sql.Tx, from, to, collector string) error {
	ifs, err := s.loadIfaces(ctx, tx, from)
	if err != nil {
		return err
	}
	for _, f := range ifs {
		var n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM ip_address WHERE interface_id = ? AND source = ?`), f.id, collector).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		nid := NewID()
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO interface (id, asset_id, name, mac, kind) VALUES (?,?,?,?,?)`),
			nid, to, nullStr(f.name), nullStr(f.mac), nullStr(f.kind)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE ip_address SET interface_id = ? WHERE interface_id = ? AND source = ?`), nid, f.id, collector); err != nil {
			return err
		}
	}
	return nil
}

// putOverride registra una decisione di correlazione fra due riferimenti.
func (s *Store) putOverride(ctx context.Context, tx *sql.Tx, r1, r2, decision, actor string, now time.Time) error {
	if r2 < r1 {
		r1, r2 = r2, r1
	}
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM correlation_override WHERE left_ref = ? AND right_ref = ?`), r1, r2); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, s.q(`INSERT INTO correlation_override (id, left_ref, right_ref, decision, author, created_at) VALUES (?,?,?,?,?,?)`),
		NewID(), r1, r2, decision, nullStr(actor), s.D.TimeArg(now))
	return err
}

// MarkDistinct registra che due asset sono macchine diverse: non saranno più
// proposti come doppioni né uniti in automatico.
func (s *Store) MarkDistinct(ctx context.Context, a, b, actor string) error {
	req := map[string]string{"a": a, "b": b}
	return s.manage(ctx, actor, ActDistinct, "pair:"+pairKey(a, b), req, func(tx *sql.Tx) error {
		if a == b {
			return invalid("servono due asset diversi")
		}
		if _, err := s.loadAsset(ctx, tx, a); err != nil {
			return err
		}
		if _, err := s.loadAsset(ctx, tx, b); err != nil {
			return err
		}
		ra, err := s.assetRefs(ctx, tx, a)
		if err != nil {
			return err
		}
		rb, err := s.assetRefs(ctx, tx, b)
		if err != nil {
			return err
		}
		if len(ra) == 0 || len(rb) == 0 {
			return invalid("un asset senza riferimenti di sorgente non si può marcare")
		}
		now := time.Now().UTC()
		actorName, _ := cleanText("attore", actor, maxActorLen, false)
		for x := range ra {
			for y := range rb {
				if err := s.putOverride(ctx, tx, x, y, "distinct", actorName, now); err != nil {
					return err
				}
			}
		}
		return s.closeFindings(ctx, tx, "pair:"+pairKey(a, b), RuleDuplicate, now)
	})
}

func pairKey(a, b string) string {
	if b < a {
		a, b = b, a
	}
	return a + "," + b
}

// ---------- Accettazione del rischio ----------

// AckFinding accetta un'incongruenza aperta: esce dalle aperte finché la
// condizione resta o fino alla scadenza. La nota è obbligatoria.
func (s *Store) AckFinding(ctx context.Context, id, note string, until *time.Time, actor string) error {
	req := map[string]any{"note": note}
	if until != nil {
		req["until"] = until.UTC()
	}
	return s.manage(ctx, actor, ActFindingAck, "finding:"+id, req, func(tx *sql.Tx) error {
		n, err := cleanText("nota", note, maxNoteLen, true)
		if err != nil {
			return err
		}
		if n == "" {
			return invalid("serve una nota che motivi l'accettazione")
		}
		now := time.Now().UTC()
		if until != nil && !until.After(now) {
			return invalid("la scadenza deve essere nel futuro")
		}
		if err := s.findingOpen(ctx, tx, id); err != nil {
			return err
		}
		var u any
		if until != nil {
			u = s.D.TimeArg(until.UTC())
		}
		actorName, _ := cleanText("attore", actor, maxActorLen, false)
		_, err = tx.ExecContext(ctx, s.q(`UPDATE finding SET ack_at = ?, ack_by = ?, ack_note = ?, ack_until = ? WHERE id = ?`),
			s.D.TimeArg(now), nullStr(actorName), n, u, id)
		return err
	})
}

// UnackFinding revoca l'accettazione: l'incongruenza torna aperta.
func (s *Store) UnackFinding(ctx context.Context, id, actor string) error {
	return s.manage(ctx, actor, ActFindingUnack, "finding:"+id, nil, func(tx *sql.Tx) error {
		if err := s.findingOpen(ctx, tx, id); err != nil {
			return err
		}
		var ack any
		if err := tx.QueryRowContext(ctx, s.q(`SELECT ack_at FROM finding WHERE id = ?`), id).Scan(&ack); err != nil {
			return err
		}
		if ack == nil {
			return invalid("l'incongruenza non è accettata")
		}
		_, err := tx.ExecContext(ctx, s.q(`UPDATE finding SET ack_at = NULL, ack_by = NULL, ack_note = NULL, ack_until = NULL WHERE id = ?`), id)
		return err
	})
}

func (s *Store) findingOpen(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrNotFound
	}
	var closed any
	err := tx.QueryRowContext(ctx, s.q(`SELECT closed_at FROM finding WHERE id = ?`), id).Scan(&closed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if closed != nil {
		return invalid("l'incongruenza è già chiusa")
	}
	return nil
}

// openFindingSQL è la condizione di un'incongruenza aperta e non accettata
// (un'accettazione scaduta non conta). Vuole now come parametro.
const openFindingSQL = `closed_at IS NULL AND (ack_at IS NULL OR (ack_until IS NOT NULL AND ack_until <= ?))`

// acceptedFindingSQL è la condizione di un'incongruenza aperta e accettata.
const acceptedFindingSQL = `closed_at IS NULL AND ack_at IS NOT NULL AND (ack_until IS NULL OR ack_until > ?)`

// ---------- Reti ----------

// NetworkRow è una rete con il numero di indirizzi che contiene.
type NetworkRow struct {
	model.Network
	IPs int `json:"ips"`
}

// ListNetworks elenca le reti.
func (s *Store) ListNetworks(ctx context.Context) ([]NetworkRow, error) {
	gw := "n.gateway"
	if s.D.Name() == "postgres" {
		gw = "host(n.gateway)"
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+textCol(s.D, "n.id")+`, `+textCol(s.D, "n.cidr")+`, n.family, COALESCE(n.vlan_id, 0), COALESCE(n.vni, 0),
		COALESCE(n.name, ''), COALESCE(n.site, ''), COALESCE(`+gw+`, ''), n.origin,
		(SELECT COUNT(*) FROM ip_address ip WHERE ip.network_id = n.id)
		FROM network n`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NetworkRow{}
	for rows.Next() {
		var r NetworkRow
		var fam int
		var origin string
		if err := rows.Scan(&r.ID, &r.CIDR, &fam, &r.VLANID, &r.VNI, &r.Name, &r.Site, &r.Gateway, &origin, &r.IPs); err != nil {
			return nil, err
		}
		r.Family, r.Origin = ipaddr.Family(fam), model.NetworkOrigin(origin)
		if p, _, err := ipaddr.ParsePrefix(r.CIDR); err == nil {
			r.CIDR = p.String()
		}
		if g, _, err := ipaddr.Parse(r.Gateway); err == nil && r.Gateway != "" {
			r.Gateway = g.String()
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		pi, _, _ := ipaddr.ParsePrefix(out[i].CIDR)
		pj, _, _ := ipaddr.ParsePrefix(out[j].CIDR)
		if pi.Addr().Is4() != pj.Addr().Is4() {
			return pi.Addr().Is4()
		}
		if c := pi.Addr().Compare(pj.Addr()); c != 0 {
			return c < 0
		}
		return pi.Bits() < pj.Bits()
	})
	return out, nil
}

// NetworkInput sono i campi di una rete dichiarata a mano.
type NetworkInput struct {
	CIDR    string `json:"cidr,omitempty"`
	VLANID  int    `json:"vlan_id,omitempty"`
	VNI     int    `json:"vni,omitempty"`
	Name    string `json:"name,omitempty"`
	Site    string `json:"site,omitempty"`
	Gateway string `json:"gateway,omitempty"`
}

func (n *NetworkInput) validate(withCIDR bool) error {
	if withCIDR {
		raw := strings.TrimSpace(n.CIDR)
		p, _, err := ipaddr.ParsePrefix(raw)
		if err != nil {
			return invalid("rete %q non valida: usare la notazione CIDR, es. 10.10.0.0/24", n.CIDR)
		}
		// ParsePrefix normalizza già: i bit di host si controllano sul testo.
		if q, err := netip.ParsePrefix(raw); err == nil && q.Masked() != q {
			return invalid("%s non è l'indirizzo di rete: forse %s", raw, q.Masked())
		}
		n.CIDR = p.String()
	}
	if n.VLANID < 0 || n.VLANID > 4094 {
		return invalid("VLAN %d fuori intervallo (1-4094)", n.VLANID)
	}
	if n.VNI < 0 || n.VNI > 16777215 {
		return invalid("VNI %d fuori intervallo (1-16777215)", n.VNI)
	}
	var err error
	if n.Name, err = cleanText("nome", n.Name, maxNameLen, false); err != nil {
		return err
	}
	if n.Site, err = cleanText("sito", n.Site, maxNameLen, false); err != nil {
		return err
	}
	n.Gateway = strings.TrimSpace(n.Gateway)
	if n.Gateway != "" {
		g, _, err := ipaddr.Parse(n.Gateway)
		if err != nil {
			return invalid("gateway %q non valido", n.Gateway)
		}
		n.Gateway = g.String()
	}
	return nil
}

// gatewayIn controlla che il gateway stia nella rete.
func gatewayIn(cidr, gw string) error {
	if gw == "" {
		return nil
	}
	p, _, _ := ipaddr.ParsePrefix(cidr)
	g, _, err := ipaddr.Parse(gw)
	if err != nil || !p.Contains(g.IP) {
		return invalid("il gateway %s non è nella rete %s", gw, cidr)
	}
	return nil
}

// AddNetwork dichiara una rete. Gli indirizzi già noti che vi rientrano vi
// vengono assegnati (se è la rete più specifica che li contiene).
func (s *Store) AddNetwork(ctx context.Context, in NetworkInput, actor string) (string, error) {
	// L'ID nasce prima, così creazione, modifiche ed eliminazione hanno lo
	// stesso soggetto nel registro.
	id := NewID()
	err := s.manage(ctx, actor, ActNetworkAdd, "network:"+id, in, func(tx *sql.Tx) error {
		if err := in.validate(true); err != nil {
			return err
		}
		if err := gatewayIn(in.CIDR, in.Gateway); err != nil {
			return err
		}
		n := &model.Network{ID: id, CIDR: in.CIDR, VLANID: in.VLANID, VNI: in.VNI, Name: in.Name, Site: in.Site, Gateway: in.Gateway, Origin: OriginManual}
		created, err := s.ensureNetwork(ctx, tx, n)
		if err != nil {
			return err
		}
		if !created {
			return invalid("la rete %s esiste già", in.CIDR)
		}
		return s.relinkIPs(ctx, tx, in.CIDR)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// UpdateNetwork modifica i dati descrittivi di una rete (non il CIDR).
func (s *Store) UpdateNetwork(ctx context.Context, id string, in NetworkInput, actor string) error {
	return s.manage(ctx, actor, ActNetworkEdit, "network:"+id, in, func(tx *sql.Tx) error {
		cidr, _, err := s.loadNetwork(ctx, tx, id)
		if err != nil {
			return err
		}
		if in.CIDR != "" {
			if p, _, err := ipaddr.ParsePrefix(in.CIDR); err != nil || p.String() != cidr {
				return invalid("il CIDR di una rete non si cambia: eliminarla e crearne una nuova")
			}
		}
		if err := in.validate(false); err != nil {
			return err
		}
		if err := gatewayIn(cidr, in.Gateway); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.q(`UPDATE network SET vlan_id = ?, vni = ?, name = ?, site = ?, gateway = ? WHERE id = ?`),
			nullInt(in.VLANID), nullInt(in.VNI), nullStr(in.Name), nullStr(in.Site), nullStr(in.Gateway), id)
		return err
	})
}

// DeleteNetwork elimina una rete dichiarata (a mano o in configurazione);
// gli indirizzi passano alla rete più specifica che resta.
func (s *Store) DeleteNetwork(ctx context.Context, id, actor string) error {
	return s.manage(ctx, actor, ActNetworkDelete, "network:"+id, nil, func(tx *sql.Tx) error {
		cidr, origin, err := s.loadNetwork(ctx, tx, id)
		if err != nil {
			return err
		}
		switch model.NetworkOrigin(origin) {
		case OriginManual, model.OriginDeclared:
		default:
			return invalid("la rete %s è importata (%s): si elimina alla sorgente, altrimenti torna al prossimo import", cidr, origin)
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE ip_address SET network_id = NULL WHERE network_id = ?`), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM network WHERE id = ?`), id); err != nil {
			return err
		}
		return s.relinkIPs(ctx, tx, cidr)
	})
}

func (s *Store) loadNetwork(ctx context.Context, tx *sql.Tx, id string) (cidr, origin string, err error) {
	if _, err := uuid.Parse(id); err != nil {
		return "", "", ErrNotFound
	}
	err = tx.QueryRowContext(ctx, s.q(`SELECT `+textCol(s.D, "cidr")+`, origin FROM network WHERE id = ?`), id).Scan(&cidr, &origin)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if p, _, perr := ipaddr.ParsePrefix(cidr); perr == nil {
		cidr = p.String()
	}
	return cidr, origin, err
}

// relinkIPs ricalcola la rete degli indirizzi che stanno in cidr.
func (s *Store) relinkIPs(ctx context.Context, tx *sql.Tx, cidr string) error {
	p, _, err := ipaddr.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	// La condizione di PostgreSQL usa già $1: niente altri segnaposto.
	cond, args := s.D.InNetwork("address", p, 1)
	rows, err := tx.QueryContext(ctx, `SELECT `+textCol(s.D, "id")+`, `+s.D.AddrSelect("address")+` FROM ip_address WHERE `+cond, args...)
	if err != nil {
		return err
	}
	type ipr struct {
		id   string
		addr ipaddr.Addr
	}
	var all []ipr
	for rows.Next() {
		var id string
		var raw any
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		a, err := s.D.ScanAddr(raw)
		if err != nil {
			rows.Close()
			return err
		}
		all = append(all, ipr{id, a})
	}
	rows.Close()
	for _, r := range all {
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE ip_address SET network_id = ? WHERE id = ?`), nullStr(s.networkFor(ctx, tx, r.addr)), r.id); err != nil {
			return err
		}
	}
	return nil
}

// ---------- Registro ----------

// ActionRow è una voce del registro delle azioni.
type ActionRow struct {
	ID      int64           `json:"id"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Target  string          `json:"target"`
	Request json.RawMessage `json:"request,omitempty"`
	Result  string          `json:"result"`
	At      time.Time       `json:"at"`
}

// ListActions elenca le azioni più recenti, facoltativamente di un soggetto.
func (s *Store) ListActions(ctx context.Context, limit int, target string) ([]ActionRow, error) {
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	q := `SELECT id, actor, action, target_ref, request, result, at FROM action_log`
	var args []any
	if target != "" {
		q += ` WHERE target_ref = ?`
		args = append(args, target)
	}
	q += fmt.Sprintf(` ORDER BY at DESC, id DESC LIMIT %d`, limit)
	rows, err := s.DB.QueryContext(ctx, s.q(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ActionRow{}
	for rows.Next() {
		var r ActionRow
		var req sql.NullString
		var at any
		if err := rows.Scan(&r.ID, &r.Actor, &r.Action, &r.Target, &req, &r.Result, &at); err != nil {
			return nil, err
		}
		if req.Valid && req.String != "" && req.String != "null" {
			r.Request = json.RawMessage(req.String)
		}
		r.At, _ = ScanTime(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordAction registra nel registro delle azioni un'operazione fatta fuori
// dal database (per esempio il cambio di una password): req non deve
// contenere segreti.
func (s *Store) RecordAction(ctx context.Context, actor, action, target string, req any) error {
	return s.logAction(ctx, s.DB, actor, action, target, req, "ok")
}
