// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package store

import (
	"context"
	"errors"
	"testing"

	"netdesk/internal/model"
)

// Carichi tipici di SQL injection: ogni valore deve arrivare al database come
// dato, mai come codice, su tutti e tre i dialetti.
var injections = []string{
	`' OR '1'='1`,
	`'; DROP TABLE asset; --`,
	`x" OR "1"="1`,
	`1; DELETE FROM asset`,
	`%' UNION SELECT id, id, id, id, id, id FROM asset --`,
	`\'; DROP TABLE finding; --`,
	`$1`, `?`, `%`, `_`,
}

func TestSQLInjection(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	a := &model.Asset{Kind: model.KindPhysical, DisplayName: "galaxy"}
	if err := s.InsertAsset(ctx, a); err != nil {
		t.Fatal(err)
	}
	before := countAssets(t, s)

	for _, p := range injections {
		// Letture con filtri forniti dall'utente: nessun risultato, nessun errore SQL.
		if rows, err := s.ListAssets(ctx, AssetFilter{Kind: p}); err != nil || len(rows) != 0 {
			t.Errorf("kind %q: %d righe, %v", p, len(rows), err)
		}
		if rows, err := s.ListAssets(ctx, AssetFilter{Status: p}); err != nil || len(rows) != 0 {
			t.Errorf("status %q: %d righe, %v", p, len(rows), err)
		}
		if rows, err := s.ListAssets(ctx, AssetFilter{Query: p}); err != nil || len(rows) != 0 {
			t.Errorf("query %q: %d righe, %v", p, len(rows), err)
		}
		if _, err := s.GetAsset(ctx, p); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetAsset %q: %v", p, err)
		}
		if rows, err := s.ListActions(ctx, 10, p); err != nil || len(rows) != 0 {
			t.Errorf("azioni %q: %d righe, %v", p, len(rows), err)
		}
		if rows, err := s.ListFindings(ctx, FindingFilter{State: "all", Rule: p}); err != nil || len(rows) != 0 {
			t.Errorf("finding %q: %d righe, %v", p, len(rows), err)
		}
		if rows, err := s.ListVulns(ctx, VulnFilter{AssetID: p, Query: p}); err != nil || len(rows) != 0 {
			t.Errorf("vulnerabilità %q: %d righe, %v", p, len(rows), err)
		}
		if _, err := s.ListPackages(ctx, p); !errors.Is(err, ErrNotFound) {
			t.Errorf("pacchetti %q: %v", p, err)
		}
		if _, err := s.ListIPs(ctx, model.IPFilter{Network: p}); err == nil {
			t.Errorf("rete %q accettata", p)
		}
		// Scritture: il testo viene salvato tale e quale.
		v := p
		if err := s.UpdateAsset(ctx, a.ID, AssetPatch{Notes: &v, Owner: &v}, "test"); err != nil {
			t.Fatalf("note %q: %v", p, err)
		}
		d, err := s.GetAsset(ctx, a.ID)
		if err != nil || d.Notes != p || d.Owner != p {
			t.Errorf("note %q salvate come %q/%q (%v)", p, d.Notes, d.Owner, err)
		}
		if err := s.UpdateAsset(ctx, p, AssetPatch{Notes: &v}, "test"); !errors.Is(err, ErrNotFound) {
			t.Errorf("UpdateAsset id %q: %v", p, err)
		}
	}
	if _, err := s.AddNetwork(ctx, NetworkInput{CIDR: "10.9.0.0/24", Name: injections[1], Site: injections[0]}, injections[2]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddNetwork(ctx, NetworkInput{CIDR: injections[1]}, "test"); !IsInvalid(err) {
		t.Errorf("CIDR iniettato: %v", err)
	}
	nets, err := s.ListNetworks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range nets {
		found = found || (n.Name == injections[1] && n.Site == injections[0])
	}
	if !found {
		t.Error("nome/sito della rete non salvati alla lettera")
	}
	// Le tabelle esistono ancora e non è sparito nulla.
	if n := countAssets(t, s); n != before {
		t.Errorf("asset: %d, attesi %d", n, before)
	}
	if _, err := s.ListFindings(ctx, FindingFilter{State: "all"}); err != nil {
		t.Errorf("tabella finding: %v", err)
	}
	if rows, _ := s.ListActions(ctx, 1000, ""); len(rows) == 0 {
		t.Error("registro vuoto")
	}
}
