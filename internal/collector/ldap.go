// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"netdesk/internal/creds"
)

// LDAP legge i computer registrati in Active Directory, FreeIPA o OpenLDAP.
//
// Target: ldaps://dc01.dominio:636 oppure ldap://ipa01.dominio con
// options.starttls = "true". Un bind con password su LDAP in chiaro viene
// rifiutato, salvo options.allow_plaintext = "true".
//
// Opzioni: flavor (ad, freeipa, openldap; vuoto = rilevamento automatico),
// base_dn (vuoto = dal RootDSE), filter (sostituisce quello del profilo),
// ca_file, page_size (predefinito 500).
// Credenziale facoltativa: Username = DN o UPN di bind, Secret = password.
type LDAP struct{}

func init() { Register(LDAP{}) }

func (LDAP) Kind() string { return "ldap" }

// ldapConn è il sottoinsieme di *ldap.Conn usato dal collettore (sostituibile nei test).
type ldapConn interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	SearchWithPaging(*ldap.SearchRequest, uint32) (*ldap.SearchResult, error)
	Close() error
}

type ldapProfile struct {
	base   func(root string) string
	filter string
	attrs  []string
}

var ldapProfiles = map[string]ldapProfile{
	"ad": {
		base:   func(root string) string { return root },
		filter: "(objectCategory=computer)",
		attrs: []string{"cn", "dNSHostName", "operatingSystem", "operatingSystemVersion",
			"userAccountControl", "lastLogonTimestamp"},
	},
	"freeipa": {
		base:   func(root string) string { return "cn=computers,cn=accounts," + root },
		filter: "(objectClass=ipaHost)",
		attrs:  []string{"cn", "fqdn", "nsOsVersion", "nsHardwarePlatform", "macAddress", "description"},
	},
	"openldap": {
		base:   func(root string) string { return root },
		filter: "(|(objectClass=ipHost)(objectClass=ieee802Device))",
		attrs:  []string{"cn", "ipHostNumber", "macAddress", "description"},
	},
}

var dialLDAP = func(ctx context.Context, src Source, cred *creds.Entry) (ldapConn, error) {
	u, err := url.Parse(src.Target)
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return nil, fmt.Errorf("ldap: target non valido %q (ldaps://host:636 o ldap://host)", src.Target)
	}
	host := u.Hostname()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if src.CAFile != "" {
		pem, err := os.ReadFile(src.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ldap: nessun certificato valido in %s", src.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	if src.Insecure {
		tlsCfg.InsecureSkipVerify = true
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := ldap.DialURL(src.Target, ldap.DialWithTLSConfig(tlsCfg), ldap.DialWithDialer(dialer))
	if err != nil {
		return nil, fmt.Errorf("ldap: connessione a %s: %w", src.Target, err)
	}
	conn.SetTimeout(60 * time.Second)
	encrypted := u.Scheme == "ldaps"
	if u.Scheme == "ldap" && src.Options["starttls"] == "true" {
		if err := conn.StartTLS(tlsCfg); err != nil {
			conn.Close()
			return nil, fmt.Errorf("ldap: StartTLS: %w", err)
		}
		encrypted = true
	}
	if cred != nil && cred.Username != "" {
		if !encrypted && src.Options["allow_plaintext"] != "true" {
			conn.Close()
			return nil, errors.New("ldap: bind con password su connessione in chiaro rifiutato (usa ldaps:// o starttls)")
		}
		if err := conn.Bind(cred.Username, cred.Secret); err != nil {
			conn.Close()
			return nil, fmt.Errorf("ldap: bind come %s: %w", cred.Username, err)
		}
	}
	return conn, nil
}

// Collect esegue una ricerca paginata dei computer.
func (LDAP) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	conn, err := dialLDAP(ctx, src, cred)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return collectLDAP(ctx, conn, src)
}

func collectLDAP(ctx context.Context, conn ldapConn, src Source) (*Result, error) {
	flavor, root, err := detectDirectory(conn, src)
	if err != nil {
		return nil, err
	}
	prof, ok := ldapProfiles[flavor]
	if !ok {
		return nil, fmt.Errorf("ldap: flavor sconosciuto %q (ad, freeipa, openldap)", flavor)
	}
	filter := prof.filter
	if f := src.Options["filter"]; f != "" {
		if _, err := ldap.CompileFilter(f); err != nil {
			return nil, fmt.Errorf("ldap: filtro non valido: %w", err)
		}
		filter = f
	}
	page := uint32(500)
	if p := src.Options["page_size"]; p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 5000 {
			return nil, fmt.Errorf("ldap: page_size non valido %q", p)
		}
		page = uint32(n)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base := prof.base(root)
	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, prof.attrs, nil)
	sr, err := conn.SearchWithPaging(req, page)
	if err != nil {
		return nil, fmt.Errorf("ldap: ricerca in %s: %w", base, err)
	}
	res := &Result{Directory: &FoundDirectory{Name: src.Name, Flavor: flavor, URL: src.Target, BaseDN: base}}
	for _, e := range sr.Entries {
		res.DirObjects = append(res.DirObjects, convertEntry(flavor, e))
	}
	return res, nil
}

// detectDirectory sceglie il flavor e la base dal RootDSE se non configurati.
func detectDirectory(conn ldapConn, src Source) (flavor, base string, err error) {
	flavor, base = src.Options["flavor"], src.Options["base_dn"]
	if flavor != "" && base != "" {
		return flavor, base, nil
	}
	req := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 10, false,
		"(objectClass=*)", []string{"defaultNamingContext", "namingContexts", "vendorName", "supportedCapabilities"}, nil)
	sr, err := conn.Search(req)
	if err != nil || len(sr.Entries) == 0 {
		return "", "", fmt.Errorf("ldap: RootDSE non leggibile, imposta options.flavor e options.base_dn: %v", err)
	}
	rd := sr.Entries[0]
	isAD := rd.GetAttributeValue("defaultNamingContext") != "" ||
		contains(rd.GetAttributeValues("supportedCapabilities"), "1.2.840.113556.1.4.800")
	if base == "" {
		base = rd.GetAttributeValue("defaultNamingContext")
	}
	if base == "" {
		for _, nc := range rd.GetAttributeValues("namingContexts") {
			if strings.HasPrefix(strings.ToLower(nc), "dc=") {
				base = nc
				break
			}
		}
	}
	if base == "" {
		return "", "", errors.New("ldap: base DN non rilevabile, imposta options.base_dn")
	}
	if flavor == "" {
		switch {
		case isAD:
			flavor = "ad"
		case strings.Contains(strings.ToLower(rd.GetAttributeValue("vendorName")), "389"):
			flavor = "freeipa" // FreeIPA usa 389 Directory Server
		default:
			flavor = "openldap"
		}
	}
	return flavor, base, nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// convertEntry normalizza un oggetto della directory.
func convertEntry(flavor string, e *ldap.Entry) FoundDirectoryObject {
	o := FoundDirectoryObject{DN: e.DN, CN: e.GetAttributeValue("cn"), Attrs: map[string][]string{}}
	for _, a := range e.Attributes {
		o.Attrs[a.Name] = a.Values
	}
	switch flavor {
	case "ad":
		o.FQDN = strings.ToLower(strings.TrimSuffix(e.GetAttributeValue("dNSHostName"), "."))
		o.OS = e.GetAttributeValue("operatingSystem")
		o.OSVersion = e.GetAttributeValue("operatingSystemVersion")
		if uac, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64); err == nil {
			enabled := uac&0x2 == 0 // ACCOUNTDISABLE
			o.Enabled = &enabled
		}
		o.LastLogon = fileTime(e.GetAttributeValue("lastLogonTimestamp"))
	case "freeipa":
		o.FQDN = strings.ToLower(e.GetAttributeValue("fqdn"))
		o.OS = e.GetAttributeValue("nsOsVersion")
		o.MACs = normMACs(e.GetAttributeValues("macAddress"))
	case "openldap":
		if strings.Contains(o.CN, ".") {
			o.FQDN = strings.ToLower(o.CN)
		}
		o.MACs = normMACs(e.GetAttributeValues("macAddress"))
		o.IPs = e.GetAttributeValues("ipHostNumber")
	}
	return o
}

// fileTime converte un FILETIME di AD (100 ns dal 1601) in una data.
func fileTime(s string) *time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	const epochDiff = 116444736000000000 // 1601-01-01 -> 1970-01-01 in unità da 100 ns
	t := time.Unix(0, (n-epochDiff)*100).UTC()
	return &t
}

func normMACs(in []string) []string {
	var out []string
	for _, m := range in {
		if hw, err := net.ParseMAC(strings.TrimSpace(m)); err == nil {
			out = append(out, hw.String())
		}
	}
	return out
}
