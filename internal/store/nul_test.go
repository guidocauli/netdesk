package store

import (
	"testing"

	"netdesk/internal/collector"
)

// Un nome con NUL o UTF-8 non valido (LLDP, SNMP, DNS) non deve bloccare la
// raccolta: prima su PostgreSQL falliva l'intero ingest.
func TestHostileBytesFromCollectors(t *testing.T) {
	s := openTest(t)
	a := vmAsset(t, "100", "web\x00evil\xff", "", "bc:24:11:00:00:01", "10.0.0.5")
	a.OSName = "Linux\x00"
	a.Interfaces[0].Name = "eth\x000"
	sw := swAsset(t, "snmp:lab/sw\x00", "sw\xc3\x28", "10.1.0.1", "Gi0/1\x00")
	ingest(t, s, "proxmox", &collector.Result{Assets: []collector.FoundAsset{a, sw},
		DNSRecords: []collector.FoundDNSRecord{dnsRec("lan", "x\x00.lan.", "A", "10.0.0.5")},
		Zones:      []collector.ZoneSync{{Server: "ns1", Zone: "lan"}},
		Links:      []collector.FoundLink{{LocalRef: "snmp:lab/sw\x00", LocalPort: "Gi0/1\x00", RemoteName: "web\x00", Method: "lldp"}}})
	reconcile(t, s)
	d := assetByName(t, s, "webevil�")
	if d == nil || d.OS != "Linux" || d.Interfaces[0].Name != "eth0" {
		t.Fatalf("asset ripulito: %+v", d)
	}
	if sw := assetByName(t, s, "sw�("); sw == nil {
		t.Error("switch con UTF-8 non valido non registrato")
	}
}

func TestSanitizeStrings(t *testing.T) {
	type inner struct {
		S  string
		B  []byte
		M  map[string]string
		P  *string
		Is []any
	}
	p := "p\x00"
	v := &inner{S: "a\x00", B: []byte{0, 1}, M: map[string]string{"k\x00": "v\xff"}, P: &p, Is: []any{"x\x00"}}
	sanitizeStrings(v)
	if v.S != "a" || len(v.B) != 2 || v.M["k"] != "v�" || len(v.M) != 1 || *v.P != "p" {
		t.Errorf("%+v %q", v, *v.P)
	}
	m := map[string]any{"a": "x\x00", "l": []any{"y\x00", map[string]any{"z": "w\x00"}}}
	sanitizeStrings(&m)
	if m["a"] != "x" || m["l"].([]any)[0] != "y" || m["l"].([]any)[1].(map[string]any)["z"] != "w" {
		t.Errorf("valori annidati in any: %#v", m)
	}
	sanitizeStrings(nil)
	sanitizeStrings((*inner)(nil))
}
