// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// DNS trasferisce intere zone (AXFR) da un server autoritativo, dirette e
// reverse, e ne conserva i record A, AAAA, PTR e CNAME.
//
// Target: server[:porta], es. ns1.elixirservices.lan o 10.10.0.53:53.
// Opzioni: zones (elenco separato da virgole, obbligatorio).
// Credenziale facoltativa per TSIG: Username = nome della chiave,
// Secret = segreto in base64, Extra["algorithm"] (predefinito hmac-sha256).
type DNS struct{}

func init() { Register(DNS{}) }

func (DNS) Kind() string { return "dns" }

var keptTypes = map[uint16]string{dns.TypeA: "A", dns.TypeAAAA: "AAAA", dns.TypePTR: "PTR", dns.TypeCNAME: "CNAME"}

func normName(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// Collect esegue un AXFR per ogni zona configurata.
func (DNS) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	server := src.Target
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	zones := strings.FieldsFunc(src.Options["zones"], func(r rune) bool { return r == ',' || r == ' ' })
	if len(zones) == 0 {
		return nil, errors.New("dns: serve options.zones (zone dirette e reverse da trasferire)")
	}
	res := &Result{}
	for _, z := range zones {
		zone := dns.Fqdn(strings.ToLower(z))
		m := new(dns.Msg)
		m.SetAxfr(zone)
		tr := &dns.Transfer{DialTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second}
		if cred != nil && cred.Username != "" {
			alg := dns.HmacSHA256
			if a := cred.Extra["algorithm"]; a != "" {
				alg = dns.Fqdn(strings.ToLower(a))
			}
			key := dns.Fqdn(cred.Username)
			tr.TsigSecret = map[string]string{key: cred.Secret}
			m.SetTsig(key, alg, 300, time.Now().Unix())
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ch, err := tr.In(m, server)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("zona %s: %v", normName(zone), err))
			continue
		}
		var recs []FoundDNSRecord
		var failed error
		for env := range ch {
			if env.Error != nil {
				failed = env.Error
				continue
			}
			for _, rr := range env.RR {
				if r, ok := convertRR(rr, src.Target, normName(zone)); ok {
					recs = append(recs, r)
				}
			}
		}
		if failed != nil {
			// Trasferimento incompleto: non si sincronizza la zona, per non
			// cancellare record validi.
			res.Warnings = append(res.Warnings, fmt.Sprintf("zona %s: %v", normName(zone), failed))
			continue
		}
		res.DNSRecords = append(res.DNSRecords, recs...)
		res.Zones = append(res.Zones, ZoneSync{Server: src.Target, Zone: normName(zone)})
	}
	if len(res.Zones) == 0 {
		return nil, fmt.Errorf("dns: nessuna zona trasferita da %s: %s", src.Target, strings.Join(res.Warnings, "; "))
	}
	return res, nil
}

func convertRR(rr dns.RR, server, zone string) (FoundDNSRecord, bool) {
	h := rr.Header()
	typ, ok := keptTypes[h.Rrtype]
	if !ok {
		return FoundDNSRecord{}, false
	}
	r := FoundDNSRecord{Server: server, Zone: zone, Name: normName(h.Name), Type: typ, TTL: int(h.Ttl)}
	switch v := rr.(type) {
	case *dns.A:
		a, _, err := ipaddr.Parse(v.A.String())
		if err != nil {
			return r, false
		}
		r.Value = a.String()
	case *dns.AAAA:
		a, _, err := ipaddr.Parse(v.AAAA.String())
		if err != nil {
			return r, false
		}
		r.Value = a.String()
	case *dns.PTR:
		r.Value = normName(v.Ptr)
	case *dns.CNAME:
		r.Value = normName(v.Target)
	}
	return r, true
}

// PTRToIP converte un nome reverse (in-addr.arpa o ip6.arpa) nell'indirizzo.
func PTRToIP(name string) (ipaddr.Addr, bool) {
	name = normName(name)
	switch {
	case strings.HasSuffix(name, ".in-addr.arpa"):
		parts := strings.Split(strings.TrimSuffix(name, ".in-addr.arpa"), ".")
		if len(parts) != 4 {
			return ipaddr.Addr{}, false
		}
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		a, _, err := ipaddr.Parse(strings.Join(parts, "."))
		return a, err == nil
	case strings.HasSuffix(name, ".ip6.arpa"):
		nib := strings.Split(strings.TrimSuffix(name, ".ip6.arpa"), ".")
		if len(nib) != 32 {
			return ipaddr.Addr{}, false
		}
		var b strings.Builder
		for i := len(nib) - 1; i >= 0; i-- {
			b.WriteString(nib[i])
			if i%4 == 0 && i > 0 {
				b.WriteByte(':')
			}
		}
		a, _, err := ipaddr.Parse(b.String())
		return a, err == nil
	}
	return ipaddr.Addr{}, false
}
