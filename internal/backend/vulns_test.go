package backend

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"netdesk/internal/api"
	"netdesk/internal/collector"
	"netdesk/internal/config"
	"netdesk/internal/ipaddr"
	"netdesk/internal/store"
	"netdesk/internal/testseed"
	"netdesk/internal/vuln"
)

func TestVulnsLocalRemote(t *testing.T) {
	st := testseed.Seed(t)
	ctx := context.Background()
	a, _, _ := ipaddr.Parse("10.0.0.77")
	sc, _ := st.StartScan(ctx, "ssh", "test", "")
	if _, err := st.Ingest(ctx, sc, &collector.Result{Assets: []collector.FoundAsset{{Ref: "ssh:lab/web", Kind: "vm", Name: "web-ssh",
		Interfaces:    []collector.FoundInterface{{Name: "eth0", MAC: "bc:24:11:00:00:77", IPs: []collector.FoundIP{{Addr: a, PrefixLen: 24}}}},
		PackagesKnown: true, Ecosystem: "AlmaLinux:9",
		Packages: []collector.FoundPackage{{Name: "openssh-server", Arch: "x86_64", Version: "0:8.7p1-38.el9_4", Source: "openssh"}}}}}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Vulns.Dir = t.TempDir()
	idx := &vuln.Index{Ecosystems: map[string]*vuln.EcoIndex{"AlmaLinux:9": {Updated: time.Now(), Newest: time.Now(), Entries: 1,
		Packages: map[string][]*vuln.Advisory{"openssh-server": {{ID: "ALSA-2024:4312", CVEs: []string{"CVE-2024-6387"}, Severity: vuln.SevHigh,
			Ranges: [][]vuln.Event{{{Introduced: "0"}, {Fixed: "8.7p1-38.el9_4.1.alma.1"}}}}}}}}}
	if err := idx.Save(cfg.Vulns.Dir); err != nil {
		t.Fatal(err)
	}
	loc := NewLocal(st, "test")
	loc.SetConfig(cfg)
	srv := httptest.NewServer(api.NewWithOptions(st, api.Options{Token: "t", Write: true, Config: cfg}))
	t.Cleanup(srv.Close)
	rem, err := NewRemote(RemoteOptions{URL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rem.Health(ctx); err != nil {
		t.Fatal(err)
	}
	cs, err := rem.CheckVulns(ctx)
	if err != nil || cs.Matches != 1 || cs.Fixable != 1 {
		t.Fatalf("controllo remoto: %+v %v", cs, err)
	}
	if cs, err := loc.CheckVulns(ctx); err != nil || cs.Matches != 1 {
		t.Fatalf("controllo locale: %+v %v", cs, err)
	}
	var id string
	rows, _ := loc.ListAssets(ctx, store.AssetFilter{Query: "web-ssh"})
	for _, r := range rows {
		if r.Name == "web-ssh" {
			id = r.ID
		}
	}
	for _, c := range []struct {
		name string
		f    func(Backend) (any, error)
	}{
		{"vulns", func(b Backend) (any, error) { return b.ListVulns(ctx, store.VulnFilter{}) }},
		{"vulns asset", func(b Backend) (any, error) {
			return b.ListVulns(ctx, store.VulnFilter{AssetID: id, FixableOnly: true, MinSeverity: "high"})
		}},
		{"pacchetti", func(b Backend) (any, error) { return b.ListPackages(ctx, id) }},
		{"stato", func(b Backend) (any, error) { return b.VulnStatus(ctx) }},
	} {
		lv, lerr := c.f(loc)
		rv, rerr := c.f(rem)
		if lerr != nil || rerr != nil {
			t.Fatalf("%s: %v / %v", c.name, lerr, rerr)
		}
		sameJSON(t, c.name, lv, rv)
	}
	if v, _ := loc.ListVulns(ctx, store.VulnFilter{}); len(v) != 1 || !v[0].Reported || v[0].Fixed != "8.7p1-38.el9_4.1.alma.1" {
		t.Errorf("vulnerabilità: %+v", v)
	}
	for _, b := range []Backend{loc, rem} {
		if _, err := b.ListPackages(ctx, "inesistente"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: pacchetti di un asset inesistente: %v", b.Describe(), err)
		}
	}
	// Server in sola lettura: il controllo è rifiutato.
	ro := remoteWith(t, st, "t", false)
	ro.Health(ctx)
	if _, err := ro.CheckVulns(ctx); !errors.Is(err, ErrReadOnly) {
		t.Errorf("sola lettura: %v", err)
	}
}
