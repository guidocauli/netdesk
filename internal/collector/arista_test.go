package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netdesk/internal/creds"
)

// fakeEAPI risponde ai comandi con le fixture di testdata/arista; i comandi
// in "missing" falliscono come su uno switch senza quella funzione.
func fakeEAPI(t *testing.T, missing map[string]bool) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "netdesk" || p != "ro-pass" || r.URL.Path != "/command-api" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			Method string `json:"method"`
			Params struct {
				Cmds   []string `json:"cmds"`
				Format string   `json:"format"`
			} `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Method != "runCmds" || req.Params.Format != "json" {
			t.Errorf("richiesta eAPI inattesa: %+v", req)
		}
		var results []json.RawMessage
		for _, c := range req.Params.Cmds {
			name := strings.ReplaceAll(strings.ReplaceAll(c, "show ", "show_"), " ", "_")
			data, err := os.ReadFile(filepath.Join("testdata", "arista", name+".json"))
			if err != nil || missing[c] {
				json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "netdesk",
					"error": map[string]any{"code": 1002, "message": "CLI command 1 of 1 '" + c + "' failed: invalid command"}})
				return
			}
			results = append(results, data)
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": "netdesk", "result": results})
	}))
}

func TestAristaFull(t *testing.T) {
	srv := fakeEAPI(t, nil)
	defer srv.Close()
	src := Source{Name: "dc", Kind: "arista", Target: srv.URL, Insecure: true}
	if _, err := (Arista{}).Collect(context.Background(), src, &creds.Entry{Username: "netdesk", Secret: "x"}); err == nil ||
		!strings.Contains(err.Error(), "accesso negato") {
		t.Errorf("password errata: %v", err)
	}
	res, err := Arista{}.Collect(context.Background(), src, &creds.Entry{Username: "netdesk", Secret: "ro-pass"})
	if err != nil {
		t.Fatal(err)
	}
	a := res.Assets[0]
	if a.Kind != "netdev" || !strings.HasPrefix(a.OSName, "Arista EOS 4.") || len(res.PolledRefs) != 1 || a.Name != "127.0.0.1" {
		t.Errorf("switch: %s %s", a.Name, a.OSName)
	}
	ifs := map[string]FoundInterface{}
	for _, fi := range a.Interfaces {
		ifs[fi.Name] = fi
	}
	vl := func(name string) map[int]string {
		out := map[int]string{}
		for _, v := range ifs[name].VLANs {
			out[v.VLAN] = v.Mode
		}
		return out
	}
	// trunk con elenco
	if m := vl("Ethernet1"); m[1] != "native" || m[10] != "tagged" || m[100] != "tagged" || len(m) != 8 {
		t.Errorf("Ethernet1: %v", m)
	}
	// trunk ALL: tutte le VLAN dello switch (20 nella fixture), nativa compresa
	if m := vl("Ethernet2"); len(m) != 20 || m[1000] != "tagged" || m[1] != "native" {
		t.Errorf("Ethernet2 (ALL): %d VLAN", len(m))
	}
	if m := vl("Ethernet3"); len(m) != 1 || m[100] != "access" {
		t.Errorf("Ethernet3 access: %v", m)
	}
	if m := vl("Ethernet4"); len(m) != 1 || m[1] != "native" || !ifs["Ethernet4"].VLANsKnown {
		t.Errorf("Ethernet4 (NONE): %v", m)
	}
	if ifs["Ethernet1"].Parent != "Port-Channel1" || ifs["Ethernet3"].Parent != "" {
		t.Errorf("membri del port-channel: %q %q", ifs["Ethernet1"].Parent, ifs["Ethernet3"].Parent)
	}
	if svi := ifs["Vlan100"]; svi.Kind != "svi" || len(svi.IPs) != 2 || vl("Vlan100")[100] != "access" {
		t.Errorf("SVI con IP secondario: %+v", svi)
	}
	if len(a.VLANs) != 20 || !a.VLANsKnown {
		t.Errorf("VLAN dello switch: %d", len(a.VLANs))
	}
	if a.MLAG == nil || a.MLAG.DomainID != "mlag-leaf12" || a.MLAG.PeerLink != "Port-Channel10" {
		t.Errorf("MLAG: %+v", a.MLAG)
	}
	if len(a.VNIs) != 3 || !a.VNIsKnown {
		t.Fatalf("VNI: %+v", a.VNIs)
	}
	if v := a.VNIs[0]; v.VNI != 10010 || v.VLAN != 10 || v.SourceIP != "10.0.250.1" || len(v.RemoteVTEPs) != 2 || v.RemoteVTEPs[0] != "10.0.250.2" {
		t.Errorf("VNI L2: %+v", v)
	}
	if v := a.VNIs[2]; v.VNI != 50001 || v.VRF != "PROD" {
		t.Errorf("VNI L3: %+v", v)
	}
	var lldp, fdb int
	for _, l := range res.Links {
		switch l.Method {
		case "lldp":
			lldp++
			if l.LocalPort == "Ethernet47" && l.RemotePort == `"597"` {
				t.Error("porta LLDP di tipo local: va usata la descrizione")
			}
			if l.LocalPort == "Ethernet1" && (l.RemoteName != "78m1" || l.RemoteMAC != "2c:60:0c:ad:30:34" ||
				l.RemotePort != "00:0f:53:2e:f1:80" || l.RemoteIP != "192.168.8.9") {
				t.Errorf("LLDP Ethernet1: %+v", l)
			}
		case "fdb":
			fdb++
		}
	}
	// nella fixture reale ogni porta con MAC appresi ha un vicino LLDP: nessun FDB
	if lldp != 41 || fdb != 0 { // 41 vicini nella fixture
		t.Errorf("collegamenti: %d LLDP, %d FDB", lldp, fdb)
	}
	if len(res.Bindings) != 1 {
		t.Errorf("ARP (stesso IP su due porte = una voce): %d", len(res.Bindings))
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "Port-Channel1") {
		t.Errorf("l'elenco VLAN malformato deve dare un avviso: %v", res.Warnings)
	}
}

func TestAristaWithoutOptionalFeatures(t *testing.T) {
	srv := fakeEAPI(t, map[string]bool{"show mlag": true, "show vxlan vni": true, "show port-channel": true})
	defer srv.Close()
	res, err := Arista{}.Collect(context.Background(), Source{Name: "dc", Target: srv.URL, Insecure: true},
		&creds.Entry{Username: "netdesk", Secret: "ro-pass"})
	if err != nil {
		t.Fatal(err)
	}
	if a := res.Assets[0]; a.MLAG != nil || a.VNIsKnown || len(a.VNIs) != 0 {
		t.Errorf("funzioni assenti non devono comparire: %+v %+v", a.MLAG, a.VNIs)
	}
}

func TestAristaSafety(t *testing.T) {
	c := &eapiClient{}
	if _, err := c.run(context.Background(), "configure terminal"); err == nil {
		t.Error("un comando di configurazione non deve partire")
	}
	if _, err := eapiURL("http://leaf1"); err == nil {
		t.Error("eAPI in chiaro accettata")
	}
	if u, err := eapiURL("leaf1.dc.lan"); err != nil || u != "https://leaf1.dc.lan/command-api" {
		t.Errorf("URL: %s %v", u, err)
	}
}

func TestParseVLANRange(t *testing.T) {
	all := []int{1, 10, 20}
	cases := map[string]int{"ALL": 3, "NONE": 0, "": 0, "1-4,10": 5, "4094": 1}
	for in, n := range cases {
		if got, err := parseVLANRange(in, all); err != nil || len(got) != n {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"0-3", "10-5", "4095", "a-b", "1-4095"} {
		if _, err := parseVLANRange(bad, all); err == nil {
			t.Errorf("%q accettato", bad)
		}
	}
}
