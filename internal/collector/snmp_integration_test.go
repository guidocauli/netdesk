package collector

import (
	"context"
	"os"
	"testing"

	"netdesk/internal/creds"
)

// Test contro un agente reale: NETDESK_TEST_SNMP=127.0.0.1 (porta 1161) con
// community netdesk-ro e utente v3 ndv3 (SHA-256 authpass123, AES privpass123).
func TestSNMPIntegration(t *testing.T) {
	host := os.Getenv("NETDESK_TEST_SNMP")
	if host == "" {
		t.Skip("NETDESK_TEST_SNMP non impostato")
	}
	src := Source{Name: "lab", Kind: "snmp", Target: host, Options: map[string]string{"port": "1161", "timeout_s": "2"}}
	for _, c := range []struct {
		name string
		cred *creds.Entry
	}{
		{"v2c", &creds.Entry{Kind: "snmp", Secret: "netdesk-ro"}},
		{"v3 authPriv", &creds.Entry{Kind: "snmp", Username: "ndv3", Secret: "authpass123",
			Extra: map[string]string{"auth_proto": "SHA256", "priv_proto": "AES", "priv_secret": "privpass123"}}},
	} {
		res, err := SNMP{}.Collect(context.Background(), src, c.cred)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		a := res.Assets[0]
		if a.Name != "netdesk-test-agent" || len(a.Interfaces) == 0 || len(res.PolledRefs) != 1 {
			t.Errorf("%s: apparato %+v", c.name, a)
		}
	}
	// Community errata: nessuna risposta, l'apparato diventa un errore.
	if _, err := (SNMP{}).Collect(context.Background(), src, &creds.Entry{Secret: "sbagliata"}); err == nil {
		t.Error("community errata accettata")
	}
	// v3 con password errata.
	bad := &creds.Entry{Username: "ndv3", Secret: "sbagliata1", Extra: map[string]string{"priv_secret": "privpass123"}}
	if _, err := (SNMP{}).Collect(context.Background(), src, bad); err == nil {
		t.Error("v3 con password errata accettato")
	}
}
