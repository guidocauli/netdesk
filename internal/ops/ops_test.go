package ops

import (
	"strings"
	"testing"

	"netdesk/internal/collector"
	"netdesk/internal/config"
)

func TestValidateSource(t *testing.T) {
	ok := []collector.Source{
		{Name: "lan", Kind: "nmap", Target: "10.0.0.0/24 10.0.1.1-20 srv.lan", Profile: "quick"},
		{Name: "pve", Kind: "proxmox", Target: "https://pve1.lan:8006", Credential: "pve"},
		{Name: "sw", Kind: "snmp", Target: "sw1.lan,sw2.lan", Credential: "snmp"},
		{Name: "dir", Kind: "ldap", Target: "ldaps://ipa.lan", Credential: "l"},
		{Name: "dns", Kind: "dns", Target: "ns1.lan:53", Options: map[string]string{"zones": "lan"}},
		{Name: "kea", Kind: "dhcp", Target: "https://kea.lan:8000/", Options: map[string]string{"format": "kea"}},
		{Name: "leases", Kind: "dhcp", Target: "/var/lib/misc/dnsmasq.leases", Options: map[string]string{"format": "dnsmasq"}},
		{Name: "a.b-c_1", Kind: "arista", Target: "leaf1.lan leaf2.lan", Credential: "eapi"},
	}
	for _, s := range ok {
		if err := ValidateSource(s); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
	}
	bad := map[string]collector.Source{
		"nome":         {Name: "-x", Kind: "nmap", Target: "10.0.0.0/24"},
		"tipo":         {Name: "x", Kind: "boh", Target: "x"},
		"vuota":        {Name: "x", Kind: "nmap", Target: " "},
		"opzione nmap": {Name: "x", Kind: "nmap", Target: "10.0.0.0/24 --script=x"},
		"host":         {Name: "x", Kind: "nmap", Target: "a;rm"},
		"profilo":      {Name: "x", Kind: "nmap", Target: "10.0.0.1", Profile: "aggressive"},
		"nmap cred":    {Name: "x", Kind: "nmap", Target: "10.0.0.1", Credential: "c"},
		"url":          {Name: "x", Kind: "proxmox", Target: "pve1.lan", Credential: "c"},
		"ldap url":     {Name: "x", Kind: "ldap", Target: "https://x", Credential: "c"},
		"cred":         {Name: "x", Kind: "ssh", Target: "srv"},
		"zone":         {Name: "x", Kind: "dns", Target: "ns1"},
		"format":       {Name: "x", Kind: "dhcp", Target: "/x"},
		"kea url":      {Name: "x", Kind: "dhcp", Target: "/x", Options: map[string]string{"format": "kea"}},
		"a capo":       {Name: "x", Kind: "ssh", Target: "srv\nx", Credential: "c"},
		"chiave":       {Name: "x", Kind: "nmap", Target: "10.0.0.1", Options: map[string]string{"A B": "1"}},
	}
	for what, s := range bad {
		if err := ValidateSource(s); err == nil {
			t.Errorf("%s: accettata", what)
		}
	}
	// Ogni tipo descritto esiste davvero.
	for _, k := range Kinds {
		if _, err := collector.Get(k.Kind); err != nil {
			t.Errorf("%s: %v", k.Kind, err)
		}
	}
	if len(Kinds) != len(collector.Kinds()) {
		t.Errorf("tipi descritti %d, registrati %v", len(Kinds), collector.Kinds())
	}
}

func TestSelect(t *testing.T) {
	off := false
	cfg := &config.Config{Sources: []collector.Source{{Name: "a"}, {Name: "b", Enabled: &off}}}
	if s, err := Select(cfg, "all"); err != nil || len(s) != 1 {
		t.Error(s, err)
	}
	if s, err := Select(cfg, "b"); err != nil || len(s) != 1 {
		t.Error(s, err)
	}
	if _, err := Select(cfg, "c"); err == nil || !strings.Contains(err.Error(), "c") {
		t.Error(err)
	}
	if _, err := Select(&config.Config{}, "all"); err == nil {
		t.Error("nessuna sorgente accettata")
	}
}
