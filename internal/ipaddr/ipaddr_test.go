package ipaddr

import (
	"bytes"
	"testing"
)

func TestParseAndScope(t *testing.T) {
	cases := []struct {
		in     string
		fam    Family
		scope  Scope
		prefix int
	}{
		{"10.0.0.5", V4, ScopePrivate, -1},
		{"10.0.0.5/24", V4, ScopePrivate, 24},
		{"8.8.8.8", V4, ScopeGlobal, -1},
		{"fe80::1%eth0", V6, ScopeLinkLocal, -1},
		{"fd00::10", V6, ScopeULA, -1},
		{"2001:db8:10::5/64", V6, ScopeGlobal, 64},
		{"::ffff:192.168.1.1", V4, ScopePrivate, -1},
		{"127.0.0.1", V4, ScopeLoopback, -1},
	}
	for _, c := range cases {
		a, p, err := Parse(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if a.Family != c.fam || a.Scope != c.scope || p != c.prefix {
			t.Errorf("%s: got fam=%d scope=%s prefix=%d", c.in, a.Family, a.Scope, p)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	for _, s := range []string{"192.168.1.10", "2001:db8::1"} {
		a, _, _ := Parse(s)
		b, err := FromBytes16(a.Bytes16())
		if err != nil || b.String() != s {
			t.Errorf("round trip %s -> %s (%v)", s, b.String(), err)
		}
	}
}

func TestRangeContains(t *testing.T) {
	p, _, _ := ParsePrefix("10.10.0.0/16")
	start, end := Range(p)
	in, _, _ := Parse("10.10.200.3")
	out, _, _ := Parse("10.11.0.1")
	v6, _, _ := Parse("2001:db8::1")
	if !(bytes.Compare(in.Bytes16(), start) >= 0 && bytes.Compare(in.Bytes16(), end) <= 0) {
		t.Error("10.10.200.3 dovrebbe essere in 10.10.0.0/16")
	}
	if bytes.Compare(out.Bytes16(), end) <= 0 {
		t.Error("10.11.0.1 non dovrebbe essere in 10.10.0.0/16")
	}
	if bytes.Compare(v6.Bytes16(), end) <= 0 && bytes.Compare(v6.Bytes16(), start) >= 0 {
		t.Error("un IPv6 non deve cadere in una rete IPv4")
	}

	p6, _, _ := ParsePrefix("2001:db8:10::/48")
	s6, e6 := Range(p6)
	a, _, _ := Parse("2001:db8:10:ffff::1")
	if !(bytes.Compare(a.Bytes16(), s6) >= 0 && bytes.Compare(a.Bytes16(), e6) <= 0) {
		t.Error("indirizzo IPv6 atteso nella /48")
	}
}
