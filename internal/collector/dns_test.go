package collector

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"netdesk/internal/creds"
)

// startAXFRServer avvia un server DNS di prova che risponde agli AXFR.
func startAXFRServer(t *testing.T, tsig map[string]string, zones map[string][]string) string {
	t.Helper()
	pc, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	for zone, records := range zones {
		zone, records := zone, records
		mux.HandleFunc(zone, func(w dns.ResponseWriter, r *dns.Msg) {
			if tsig != nil && (r.IsTsig() == nil || w.TsigStatus() != nil) {
				m := new(dns.Msg)
				m.SetRcode(r, dns.RcodeRefused)
				w.WriteMsg(m)
				return
			}
			soa, _ := dns.NewRR(zone + " 3600 IN SOA ns1." + zone + " admin." + zone + " 1 3600 600 86400 300")
			var rrs []dns.RR
			rrs = append(rrs, soa)
			for _, s := range records {
				rr, err := dns.NewRR(s)
				if err != nil {
					t.Errorf("record di prova %q: %v", s, err)
					continue
				}
				rrs = append(rrs, rr)
			}
			rrs = append(rrs, soa)
			ch := make(chan *dns.Envelope)
			tr := new(dns.Transfer)
			go func() {
				ch <- &dns.Envelope{RR: rrs}
				close(ch)
			}()
			if tsig != nil {
				w.TsigTimersOnly(false)
			}
			tr.Out(w, r, ch)
			w.Close()
		})
	}
	srv := &dns.Server{Listener: pc, Handler: mux, TsigSecret: tsig}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	time.Sleep(50 * time.Millisecond)
	return pc.Addr().String()
}

var testZones = map[string][]string{
	"elixirservices.lan.": {
		"galaxy01.elixirservices.lan. 300 IN A 10.10.5.20",
		"galaxy01.elixirservices.lan. 300 IN AAAA 2001:db8:10::20",
		"www.elixirservices.lan. 300 IN CNAME galaxy01.elixirservices.lan.",
		"old.elixirservices.lan. 300 IN A 10.10.5.99",
		"elixirservices.lan. 300 IN MX 10 mx.elixirservices.lan.",
	},
	"5.10.10.in-addr.arpa.": {
		"20.5.10.10.in-addr.arpa. 300 IN PTR galaxy01.elixirservices.lan.",
	},
}

func TestDNSAXFR(t *testing.T) {
	addr := startAXFRServer(t, nil, testZones)
	res, err := DNS{}.Collect(context.Background(), Source{Kind: "dns", Target: addr,
		Options: map[string]string{"zones": "elixirservices.lan, 5.10.10.in-addr.arpa"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Zones) != 2 {
		t.Fatalf("attese 2 zone sincronizzate, %d", len(res.Zones))
	}
	types := map[string]int{}
	for _, r := range res.DNSRecords {
		types[r.Type]++
	}
	if types["A"] != 2 || types["AAAA"] != 1 || types["CNAME"] != 1 || types["PTR"] != 1 || types["MX"] != 0 {
		t.Errorf("record inattesi: %v", types)
	}
}

func TestDNSAXFRWithTSIG(t *testing.T) {
	secret := "c2VncmV0by1kaS1wcm92YS1uZXRkZXNrLTEyMzQ1Ng=="
	addr := startAXFRServer(t, map[string]string{"netdesk-key.": secret}, testZones)
	src := Source{Kind: "dns", Target: addr, Options: map[string]string{"zones": "elixirservices.lan"}}
	if _, err := (DNS{}).Collect(context.Background(), src, nil); err == nil {
		t.Error("senza TSIG il trasferimento doveva fallire")
	}
	res, err := DNS{}.Collect(context.Background(), src, &creds.Entry{Kind: "dns", Username: "netdesk-key", Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.DNSRecords) != 4 {
		t.Errorf("attesi 4 record con TSIG, trovati %d", len(res.DNSRecords))
	}
}

func TestPTRToIP(t *testing.T) {
	cases := map[string]string{
		"20.5.10.10.in-addr.arpa.": "10.10.5.20",
		"0.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.8.b.d.0.1.0.0.2.ip6.arpa.": "2001:db8:10::20",
	}
	for in, want := range cases {
		a, ok := PTRToIP(in)
		if !ok || a.String() != want {
			t.Errorf("%s -> %s (%v), atteso %s", in, a.String(), ok, want)
		}
	}
	if _, ok := PTRToIP("5.10.10.in-addr.arpa"); ok {
		t.Error("un nome di zona non è un indirizzo")
	}
}
