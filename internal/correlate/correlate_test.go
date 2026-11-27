package correlate

import "testing"

func TestCompare(t *testing.T) {
	th := DefaultThresholds
	cases := []struct {
		name string
		a, b Identity
		want Decision
	}{
		{"uuid", Identity{VMUUID: "ABC"}, Identity{VMUUID: "abc"}, Merge},
		{"mac globale + fqdn", Identity{MACs: []string{"00:50:56:aa:bb:cc"}, FQDN: "web01.elixirservices.lan."},
			Identity{MACs: []string{"00-50-56-AA-BB-CC"}, FQDN: "web01.elixirservices.lan"}, Merge},
		{"mac globale da solo", Identity{MACs: []string{"00:50:56:aa:bb:cc"}}, Identity{MACs: []string{"00:50:56:aa:bb:cc"}}, Candidate},
		{"mac locale da solo", Identity{MACs: []string{"02:00:00:aa:bb:cc"}}, Identity{MACs: []string{"02:00:00:aa:bb:cc"}}, Candidate},
		{"mac locale + fqdn non unisce", Identity{MACs: []string{"02:00:00:aa:bb:cc"}, FQDN: "x.lan"},
			Identity{MACs: []string{"02:00:00:aa:bb:cc"}, FQDN: "x.lan"}, Candidate},
		{"fqdn", Identity{FQDN: "db01.lan"}, Identity{FQDN: "DB01.lan"}, Candidate},
		{"solo ip", Identity{IPs: []string{"10.0.0.1"}}, Identity{IPs: []string{"10.0.0.1"}}, NoLink},
		{"niente", Identity{}, Identity{}, NoLink},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b, th); got.Decision != c.want {
			t.Errorf("%s: atteso %s, ottenuto %s (%.2f %v)", c.name, c.want, got.Decision, got.Score, got.Matched)
		}
	}
}

func TestFQDNList(t *testing.T) {
	a := Identity{FQDNs: []string{"web01.lan.", "alias.lan"}, Serial: "X1"}
	b := Identity{FQDNs: []string{"WEB01.lan"}, Serial: "X1"}
	r := Compare(a, b, DefaultThresholds)
	if r.Decision != Merge || r.Score != 0.85 {
		t.Errorf("serial + nome comune: %+v", r)
	}
	c := Identity{FQDNs: []string{"", "."}}
	d := Identity{FQDNs: []string{""}}
	if Compare(c, d, DefaultThresholds).Score != 0 {
		t.Error("nomi vuoti considerati uguali")
	}
}
