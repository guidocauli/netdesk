package collector

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netdesk/internal/creds"
)

var testNow = time.Date(2026, 11, 21, 9, 0, 0, 0, time.UTC)

func TestParseISCLeases(t *testing.T) {
	data := `# dhcpd.leases
lease 10.10.50.10 {
  starts 4 2026/11/20 08:00:00;
  ends 4 2026/11/21 08:00:00;
  binding state active;
  hardware ethernet 00:1b:21:00:00:10;
  client-hostname "vecchio";
}
lease 10.10.50.10 {
  starts 5 2026/11/21 08:00:00;
  ends 6 2026/11/22 08:00:00;
  binding state active;
  hardware ethernet 00:1b:21:00:00:10;
  client-hostname "laptop-guido";
}
lease 10.10.50.11 {
  ends 6 2026/11/22 08:00:00;
  binding state free;
  hardware ethernet 00:1b:21:00:00:11;
}
lease 10.10.50.12 {
  ends 3 2026/11/19 08:00:00;
  binding state active;
  hardware ethernet 00:1b:21:00:00:12;
}
lease 10.10.50.13 {
  ends never;
  binding state active;
  hardware ethernet 00:1b:21:00:00:13;
}
`
	b, err := ParseISCLeases(strings.NewReader(data), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 2 || b[0].IP.String() != "10.10.50.10" || b[0].Hostname != "laptop-guido" || b[1].IP.String() != "10.10.50.13" {
		t.Errorf("lease ISC (ultimo blocco, solo attivi non scaduti): %+v", b)
	}
}

func TestParseDnsmasqLeases(t *testing.T) {
	data := "1800000000 00:1b:21:00:00:20 10.10.60.20 stampante *\n" +
		"1700000000 00:1b:21:00:00:21 10.10.60.21 scaduto *\n" +
		"0 00:1b:21:00:00:22 10.10.60.22 * *\n" +
		"duid 00:01:00:01\n"
	b, err := ParseDnsmasqLeases(strings.NewReader(data), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 2 || b[0].Hostname != "stampante" || b[1].Hostname != "" {
		t.Errorf("lease dnsmasq: %+v", b)
	}
}

func TestKea(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		if u != "kea" || p != "pw" {
			w.WriteHeader(401)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var cmd struct{ Command string }
		json.Unmarshal(body, &cmd)
		switch cmd.Command {
		case "lease4-get-all":
			w.Write([]byte(`[{"result":0,"arguments":{"leases":[
				{"ip-address":"10.10.70.5","hw-address":"00:1b:21:00:00:30","hostname":"pc5.lan.","state":0},
				{"ip-address":"10.10.70.6","hw-address":"00:1b:21:00:00:31","state":2}]}}]`))
		case "lease6-get-all":
			w.Write([]byte(`[{"result":3,"text":"0 IPv6 lease(s) found."}]`))
		}
	}))
	defer srv.Close()
	src := Source{Kind: "dhcp", Target: srv.URL, Options: map[string]string{"format": "kea", "v6": "true"}}
	if _, err := (DHCP{}).Collect(context.Background(), src, nil); err == nil {
		t.Error("senza credenziale doveva fallire")
	}
	res, err := DHCP{}.Collect(context.Background(), src, &creds.Entry{Username: "kea", Secret: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Bindings) != 1 || res.Bindings[0].Hostname != "pc5.lan" {
		t.Errorf("lease Kea (solo stato 0): %+v", res.Bindings)
	}
	if _, err := ParseKeaLeases([]byte(`[{"result":1,"text":"lease_cmds non caricato"}]`)); err == nil {
		t.Error("errore Kea ignorato")
	}
}

func TestDHCPFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.leases")
	os.WriteFile(path, []byte("0 00:1b:21:00:00:22 10.10.60.22 nas *\n"), 0o600)
	res, err := DHCP{}.Collect(context.Background(), Source{Target: path, Options: map[string]string{"format": "dnsmasq", "unknown": "ignore"}}, nil)
	if err != nil || len(res.Bindings) != 1 || !res.BindingsUnknownIgnore {
		t.Errorf("file dnsmasq: %+v %v", res, err)
	}
	if _, err := (DHCP{}).Collect(context.Background(), Source{Target: path}, nil); err == nil {
		t.Error("formato mancante accettato")
	}
}

func TestOPNsense(t *testing.T) {
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if u, p, _ := r.BasicAuth(); u != "key" || p != "secret" {
				w.WriteHeader(401)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/api/interfaces/overview/export", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"identifier":"lan","description":"LAN","device":"vtnet1","macaddr":"bc:24:11:ff:00:01",
			"ipv4":[{"ipaddr":"10.10.0.1","subnetbits":24}],"ipv6":[{"ipaddr":"fe80::1","subnetbits":64}]},
			{"identifier":"opt1","description":"CEPH","device":"vlan01","vlan_tag":"1008","ipv4":[{"ipaddr":"10.100.8.1/24"}]}]`))
	}))
	// la versione installata conosce solo il nome camelCase
	mux.HandleFunc("/api/diagnostics/interface/getArp", auth(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"ip":"10.10.0.50","mac":"bc:24:11:aa:bb:cc","hostname":"","expired":false},
			{"ip":"10.10.0.51","mac":"(incomplete)"},{"ip":"10.10.0.52","mac":"00:1b:21:00:00:52","expired":true}]`))
	}))
	mux.HandleFunc("/api/kea/leases4/search", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			return
		}
		w.Write([]byte(`{"total":1,"rows":[{"address":"10.10.70.9","hwaddr":"00:1b:21:00:00:39","hostname":"tablet"}]}`))
	}))
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	src := Source{Name: "fw", Kind: "opnsense", Target: srv.URL, Insecure: true}
	if _, err := (OPNsense{}).Collect(context.Background(), src, &creds.Entry{Username: "key", Secret: "x"}); err == nil ||
		!strings.Contains(err.Error(), "accesso negato") {
		t.Errorf("chiave errata: %v", err)
	}
	res, err := OPNsense{}.Collect(context.Background(), src, &creds.Entry{Username: "key", Secret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 1 || len(res.Assets[0].Interfaces) != 2 || res.Assets[0].Kind != "netdev" {
		t.Errorf("firewall: %+v", res.Assets)
	}
	for _, fi := range res.Assets[0].Interfaces {
		if fi.Name == "vlan01" && (len(fi.VLANs) != 1 || fi.VLANs[0].VLAN != 1008) {
			t.Errorf("VLAN dell'interfaccia: %+v", fi)
		}
	}
	if len(res.Networks) != 2 || res.Networks[1].VLANID != 1008 || res.Networks[0].CIDR != "10.10.0.0/24" {
		t.Errorf("reti: %+v", res.Networks)
	}
	if len(res.Bindings) != 2 {
		t.Errorf("attese 2 associazioni (ARP valida + lease), %+v", res.Bindings)
	}
}
