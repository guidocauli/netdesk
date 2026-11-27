package collector

import (
	"context"
	"os"
	"strings"
	"testing"

	"netdesk/internal/creds"
)

// Test contro un server reale: NETDESK_TEST_LDAP=ldap://127.0.0.1 con un
// OpenLDAP che contiene dc=netdesk,dc=test (admin/adminpw).
func TestLDAPIntegration(t *testing.T) {
	url := os.Getenv("NETDESK_TEST_LDAP")
	if url == "" {
		t.Skip("NETDESK_TEST_LDAP non impostato")
	}
	admin := &creds.Entry{Kind: "ldap", Username: "cn=admin,dc=netdesk,dc=test", Secret: "adminpw"}
	src := Source{Name: "test", Target: url, Options: map[string]string{}}

	// Bind con password in chiaro: rifiutato.
	if _, err := (LDAP{}).Collect(context.Background(), src, admin); err == nil || !strings.Contains(err.Error(), "in chiaro") {
		t.Errorf("bind in chiaro non rifiutato: %v", err)
	}
	// Password errata con allow_plaintext: errore di bind.
	src.Options["allow_plaintext"] = "true"
	bad := *admin
	bad.Secret = "sbagliata"
	if _, err := (LDAP{}).Collect(context.Background(), src, &bad); err == nil {
		t.Error("password errata accettata")
	}
	// Anonimo con rilevamento automatico.
	res, err := LDAP{}.Collect(context.Background(), Source{Name: "test", Target: url}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Directory.Flavor != "openldap" || res.Directory.BaseDN != "dc=netdesk,dc=test" {
		t.Errorf("rilevamento: %+v", res.Directory)
	}
	if len(res.DirObjects) != 1 || res.DirObjects[0].FQDN != "galaxy01.netdesk.test" ||
		len(res.DirObjects[0].MACs) != 1 || res.DirObjects[0].IPs[0] != "10.10.5.20" {
		t.Errorf("oggetti: %+v", res.DirObjects)
	}
	// Bind autenticato consentito esplicitamente.
	if _, err := (LDAP{}).Collect(context.Background(), src, admin); err != nil {
		t.Errorf("bind admin: %v", err)
	}
}
