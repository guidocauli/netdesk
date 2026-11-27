package collector

import (
	"context"
	"os/exec"
	"slices"
	"testing"
)

const nmapXML = `<?xml version="1.0"?>
<nmaprun scanner="nmap">
<host><status state="up"/>
<address addr="10.10.5.20" addrtype="ipv4"/>
<address addr="BC:24:11:AA:BB:CC" addrtype="mac" vendor="Proxmox Server Solutions"/>
<hostnames><hostname name="galaxy01.elixirservices.lan" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="10.0p2"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/></port>
</ports>
<os><osmatch name="Linux 5.0 - 6.2" accuracy="96"/><osmatch name="Linux 4.15" accuracy="90"/></os>
</host>
<host><status state="down"/><address addr="10.10.5.99" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="10.10.5.50" addrtype="ipv4"/></host>
</nmaprun>`

func TestParseNmapXML(t *testing.T) {
	assets, err := ParseNmapXML([]byte(nmapXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 {
		t.Fatalf("attesi 2 host attivi, trovati %d", len(assets))
	}
	a := assets[0]
	if a.Name != "galaxy01.elixirservices.lan" || a.Interfaces[0].MAC != "bc:24:11:aa:bb:cc" || !a.Scanned {
		t.Errorf("host inatteso: %+v", a)
	}
	if a.OSName != "Linux 5.0 - 6.2" || a.OSAccuracy != 96 {
		t.Errorf("OS: %s %d", a.OSName, a.OSAccuracy)
	}
	if len(a.Services) != 2 || a.Services[0].Product != "OpenSSH" {
		t.Errorf("servizi: %+v", a.Services)
	}
	if assets[1].Name != "10.10.5.50" {
		t.Errorf("senza PTR il nome deve essere l'IP: %s", assets[1].Name)
	}
}

func TestSplitTargets(t *testing.T) {
	v4, v6, err := splitTargets("10.10.0.0/16, 192.168.1.10 2001:db8::/120 host01.lan")
	if err != nil || len(v4) != 3 || len(v6) != 1 {
		t.Fatalf("v4=%v v6=%v err=%v", v4, v6, err)
	}
	for _, bad := range []string{"--script=evil", "-iL /etc/passwd", "10.0.0.0/33", "a;b", "", "2001:db8::/64"} {
		if _, _, err := splitTargets(bad); err == nil {
			t.Errorf("target %q accettato", bad)
		}
	}
}

func TestNmapArgs(t *testing.T) {
	a, err := nmapArgs(Source{Profile: "full", Options: map[string]string{"max_rate": "200"}}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(a, "-6") || !slices.Contains(a, "-sT") || slices.Contains(a, "-O") || !slices.Contains(a, "200") {
		t.Errorf("argomenti inattesi: %v", a)
	}
	a, _ = nmapArgs(Source{Profile: "full"}, false, true)
	if !slices.Contains(a, "-sS") || !slices.Contains(a, "-O") {
		t.Errorf("come root servono -sS e -O: %v", a)
	}
	for _, bad := range []Source{
		{Profile: "aggressivo"},
		{Options: map[string]string{"timing": "9"}},
		{Options: map[string]string{"ports": "22 --script x"}},
	} {
		if _, err := nmapArgs(bad, false, false); err == nil {
			t.Errorf("opzioni accettate: %+v", bad)
		}
	}
}

// TestNmapLocalhost esegue una scansione reale su 127.0.0.1 se nmap è installato.
func TestNmapLocalhost(t *testing.T) {
	if _, err := exec.LookPath("nmap"); err != nil {
		t.Skip("nmap non installato")
	}
	res, err := Nmap{}.Collect(context.Background(), Source{Kind: "nmap", Target: "127.0.0.1", Profile: "discovery"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 1 || res.Assets[0].Interfaces[0].IPs[0].Addr.String() != "127.0.0.1" {
		t.Errorf("risultato inatteso: %+v", res.Assets)
	}
}
