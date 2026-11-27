package collector

import (
	"context"
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

type fakeLDAP struct {
	rootDSE  *ldap.Entry
	entries  []*ldap.Entry
	lastBase string
	lastFilt string
	pageSize uint32
}

func (f *fakeLDAP) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if f.rootDSE == nil {
		return nil, errors.New("no rootdse")
	}
	return &ldap.SearchResult{Entries: []*ldap.Entry{f.rootDSE}}, nil
}

func (f *fakeLDAP) SearchWithPaging(r *ldap.SearchRequest, size uint32) (*ldap.SearchResult, error) {
	f.lastBase, f.lastFilt, f.pageSize = r.BaseDN, r.Filter, size
	return &ldap.SearchResult{Entries: f.entries}, nil
}

func (f *fakeLDAP) Close() error { return nil }

func TestLDAPActiveDirectory(t *testing.T) {
	f := &fakeLDAP{
		rootDSE: ldap.NewEntry("", map[string][]string{"defaultNamingContext": {"DC=cnr,DC=local"}}),
		entries: []*ldap.Entry{
			ldap.NewEntry("CN=PC01,OU=Lab,DC=cnr,DC=local", map[string][]string{
				"cn": {"PC01"}, "dNSHostName": {"PC01.cnr.local"}, "operatingSystem": {"Windows 11 Pro"},
				"userAccountControl": {"4096"}, "lastLogonTimestamp": {"134070624000000000"}}),
			ldap.NewEntry("CN=OLD,DC=cnr,DC=local", map[string][]string{
				"cn": {"OLD"}, "userAccountControl": {"4098"}}),
		},
	}
	res, err := collectLDAP(context.Background(), f, Source{Name: "ad"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Directory.Flavor != "ad" || f.lastBase != "DC=cnr,DC=local" || f.lastFilt != "(objectCategory=computer)" || f.pageSize != 500 {
		t.Errorf("ricerca inattesa: %+v base=%s filter=%s", res.Directory, f.lastBase, f.lastFilt)
	}
	pc := res.DirObjects[0]
	if pc.FQDN != "pc01.cnr.local" || pc.OS != "Windows 11 Pro" || pc.Enabled == nil || !*pc.Enabled {
		t.Errorf("PC01: %+v", pc)
	}
	if pc.LastLogon == nil || pc.LastLogon.Year() != 2025 {
		t.Errorf("lastLogonTimestamp mal convertito: %v", pc.LastLogon)
	}
	if old := res.DirObjects[1]; old.Enabled == nil || *old.Enabled {
		t.Errorf("account disabilitato non riconosciuto: %+v", old)
	}
}

func TestLDAPFreeIPA(t *testing.T) {
	f := &fakeLDAP{
		rootDSE: ldap.NewEntry("", map[string][]string{"namingContexts": {"cn=changelog", "dc=elixirservices,dc=lan"}, "vendorName": {"389 Project"}}),
		entries: []*ldap.Entry{ldap.NewEntry("fqdn=galaxy01.elixirservices.lan,cn=computers,cn=accounts,dc=elixirservices,dc=lan",
			map[string][]string{"fqdn": {"galaxy01.elixirservices.lan"}, "macAddress": {"BC:24:11:AA:BB:CC", "rotto"}})},
	}
	res, err := collectLDAP(context.Background(), f, Source{Name: "ipa"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Directory.Flavor != "freeipa" || f.lastBase != "cn=computers,cn=accounts,dc=elixirservices,dc=lan" {
		t.Errorf("rilevamento FreeIPA: %+v %s", res.Directory, f.lastBase)
	}
	o := res.DirObjects[0]
	if o.FQDN != "galaxy01.elixirservices.lan" || len(o.MACs) != 1 || o.MACs[0] != "bc:24:11:aa:bb:cc" || o.Enabled != nil {
		t.Errorf("oggetto FreeIPA: %+v", o)
	}
}

func TestLDAPOptions(t *testing.T) {
	f := &fakeLDAP{entries: nil}
	if _, err := collectLDAP(context.Background(), f, Source{Options: map[string]string{"flavor": "ad"}}); err == nil {
		t.Error("senza RootDSE e senza base_dn doveva fallire")
	}
	src := Source{Options: map[string]string{"flavor": "openldap", "base_dn": "dc=x", "filter": "(cn=*"}}
	if _, err := collectLDAP(context.Background(), f, src); err == nil {
		t.Error("filtro malformato accettato")
	}
	src.Options["filter"] = "(objectClass=device)"
	src.Options["page_size"] = "0"
	if _, err := collectLDAP(context.Background(), f, src); err == nil {
		t.Error("page_size 0 accettato")
	}
	src.Options["page_size"] = "100"
	if _, err := collectLDAP(context.Background(), f, src); err != nil || f.lastFilt != "(objectClass=device)" || f.pageSize != 100 {
		t.Errorf("opzioni ignorate: %v %s %d", err, f.lastFilt, f.pageSize)
	}
}

func TestLDAPPlaintextBindRefused(t *testing.T) {
	_, err := LDAP{}.Collect(context.Background(), Source{Target: "ftp://x"}, nil)
	if err == nil {
		t.Error("schema non LDAP accettato")
	}
}
