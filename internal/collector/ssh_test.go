package collector

import (
	"strings"
	"testing"

	"netdesk/internal/creds"
)

const sshDebianOut = `@@os
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
ID=debian
VERSION_ID="12"
@@host
pve07.elixirservices.lan
@@uuid
4C4C4544-0042-3510-8051-B4C04F4E4C32
@@virt
none
@@kernel
6.8.12-4-pve
@@link
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
2: eno1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq master vmbr0 state UP mode DEFAULT group default qlen 1000\    link/ether b4:96:91:aa:bb:01 brd ff:ff:ff:ff:ff:ff
5: vmbr0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\    link/ether b4:96:91:aa:bb:01 brd ff:ff:ff:ff:ff:ff
6: vmbr0.1688@vmbr0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP\    link/ether b4:96:91:aa:bb:01 brd ff:ff:ff:ff:ff:ff
@@addr
1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
5: vmbr0    inet 10.10.8.17/24 scope global vmbr0\       valid_lft forever preferred_lft forever
5: vmbr0    inet6 fe80::b696:91ff:feaa:bb01/64 scope link \       valid_lft forever preferred_lft forever
6: vmbr0.1688    inet 192.168.168.17/24 scope global vmbr0.1688\       valid_lft forever preferred_lft forever
@@dpkg
ii 	openssh-server	amd64	1:9.2p1-2+deb12u3	openssh	1:9.2p1-2+deb12u3
rc 	oldpkg	amd64	1.0-1	oldpkg	1.0-1
ii 	libc6	amd64	2.36-9+deb12u7	glibc	2.36-9+deb12u7
ii 	libpython3.11	amd64	3.11.2-6+b1	python3.11	3.11.2-6
hi 	pve-manager	all	8.2.7	pve-manager	8.2.7
ii 	proxmox-kernel-6.8.12-4-pve-signed	amd64	6.8.12-4	proxmox-kernel-signed	6.8.12-4
ii 	proxmox-kernel-6.8.8-2-pve-signed	amd64	6.8.8-2	proxmox-kernel-signed	6.8.8-2
ii 	linux-image-6.1.0-25-amd64	amd64	6.1.106-3	linux-signed-amd64	6.1.106-3
ii 	linux-image-6.1.0-26-amd64	amd64	6.1.112-1	linux-signed-amd64	6.1.112-1
@@rpm
@@end
`

func TestParseSSHDebian(t *testing.T) {
	fa, warn := parseSSHOutput("ssh:lab/10.10.8.17", sshDebianOut, "10.10.8.17")
	if len(warn) != 0 {
		t.Errorf("avvisi: %v", warn)
	}
	if fa.Name != "pve07.elixirservices.lan" || fa.Kind != "hypervisor" || fa.Ecosystem != "Debian:12" ||
		fa.OSVersion != "12" || fa.VMUUID != "4c4c4544-0042-3510-8051-b4c04f4e4c32" || !fa.PackagesKnown {
		t.Fatalf("asset: %+v", fa)
	}
	names := map[string]FoundPackage{}
	for _, p := range fa.Packages {
		names[p.Name] = p
	}
	if _, ok := names["oldpkg"]; ok {
		t.Error("pacchetto rimosso (rc) incluso")
	}
	if p := names["libpython3.11"]; p.Source != "python3.11" || p.SourceVersion != "3.11.2-6" || p.Version != "3.11.2-6+b1" {
		t.Errorf("sorgente: %+v", p)
	}
	if _, ok := names["pve-manager"]; !ok {
		t.Error("pacchetto bloccato (hi) escluso")
	}
	// Nessun linux-image corrisponde al kernel avviato (pve): restano entrambi.
	if _, ok := names["linux-image-6.1.0-25-amd64"]; !ok {
		t.Error("kernel Debian scartato senza motivo")
	}
	// Il kernel Proxmox non in uso viene scartato, quello in uso resta.
	if _, ok := names["proxmox-kernel-6.8.8-2-pve-signed"]; ok {
		t.Error("kernel non in uso incluso")
	}
	if _, ok := names["proxmox-kernel-6.8.12-4-pve-signed"]; !ok {
		t.Error("kernel in uso scartato")
	}
	if len(fa.Interfaces) != 3 {
		t.Fatalf("interfacce: %+v", fa.Interfaces)
	}
	var primary int
	for _, fi := range fa.Interfaces {
		if fi.Name == "lo" {
			t.Error("loopback inclusa")
		}
		if fi.Name == "vmbr0.1688" && (fi.MAC != "b4:96:91:aa:bb:01" || len(fi.IPs) != 1) {
			t.Errorf("sottointerfaccia: %+v", fi)
		}
		for _, ip := range fi.IPs {
			if ip.Primary {
				primary++
				if ip.Addr.String() != "10.10.8.17" || ip.PrefixLen != 24 {
					t.Errorf("primario %+v", ip)
				}
			}
		}
	}
	if primary != 1 {
		t.Errorf("%d indirizzi primari", primary)
	}
}

const sshAlmaOut = `@@os
NAME="AlmaLinux"
ID="almalinux"
VERSION_ID="9.4"
PRETTY_NAME="AlmaLinux 9.4 (Seafoam Ocelot)"
@@host
galaxy01
@@uuid
@@virt
kvm
@@kernel
5.14.0-427.13.1.el9_4.x86_64
@@link
2: ens18: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\    link/ether bc:24:11:00:00:01 brd ff:ff:ff:ff:ff:ff
@@addr
2: ens18    inet 10.10.9.42/24 brd 10.10.9.255 scope global noprefixroute ens18\       valid_lft forever preferred_lft forever
2: ens18    inet6 2001:db8:9::42/64 scope global\       valid_lft forever preferred_lft forever
@@dpkg
@@rpm
openssh-server	x86_64	0:8.7p1-38.el9_4.1	openssh-8.7p1-38.el9_4.1.src.rpm
gpg-pubkey	(none)	0:b86b3716-61e69f29	(none)
kernel-core	x86_64	0:5.14.0-427.13.1.el9_4	kernel-5.14.0-427.13.1.el9_4.src.rpm
kernel-core	x86_64	0:5.14.0-362.24.1.el9_3	kernel-5.14.0-362.24.1.el9_3.src.rpm
kernel-tools	x86_64	0:5.14.0-427.13.1.el9_4	kernel-5.14.0-427.13.1.el9_4.src.rpm
@@end
`

func TestParseSSHAlma(t *testing.T) {
	fa, warn := parseSSHOutput("ssh:lab/galaxy01", sshAlmaOut, "2001:db8:9:0::42")
	if len(warn) != 0 || fa.Ecosystem != "AlmaLinux:9" || fa.Kind != "vm" || fa.VMUUID != "" {
		t.Fatalf("asset %+v %v", fa, warn)
	}
	if len(fa.Packages) != 3 {
		t.Fatalf("pacchetti %+v", fa.Packages)
	}
	for _, p := range fa.Packages {
		if p.Name == "kernel-core" && p.Version != "0:5.14.0-427.13.1.el9_4" {
			t.Errorf("kernel non in uso: %+v", p)
		}
		if p.Name == "openssh-server" && p.Source != "openssh" {
			t.Errorf("sorgente rpm: %+v", p)
		}
	}
	ips := fa.Interfaces[0].IPs
	if len(ips) != 2 || ips[0].Primary || !ips[1].Primary {
		t.Errorf("primario IPv6 non riconosciuto: %+v", ips)
	}
}

func TestParseSSHUnsupported(t *testing.T) {
	out := strings.Replace(sshAlmaOut, `ID="almalinux"`, `ID="ol"`, 1)
	fa, warn := parseSSHOutput("ssh:x/y", out, "")
	if fa.Ecosystem != "" || !fa.PackagesKnown || len(warn) != 1 || !strings.Contains(warn[0], "non supportato") {
		t.Errorf("%+v %v", fa.Ecosystem, warn)
	}
	fa, warn = parseSSHOutput("ssh:x/y", "@@os\nID=alpine\nVERSION_ID=3.20\n@@host\nalp\n@@dpkg\n@@rpm\n@@end\n", "10.0.0.1")
	if fa.PackagesKnown || len(warn) != 1 || fa.Name != "alp" {
		t.Errorf("alpine: %+v %v", fa, warn)
	}
}

func TestSSHOptions(t *testing.T) {
	for _, o := range []map[string]string{{"port": "0"}, {"timeout_s": "x"}, {"parallel": "100"}, {"host_key": "yes"}} {
		if _, err := sshOptions(Source{Options: o}); err == nil {
			t.Errorf("%v accettato", o)
		}
	}
	if _, err := (SSH{}).Collect(t.Context(), Source{Target: "h"}, nil); err == nil {
		t.Error("senza credenziale")
	}
	if _, err := (SSH{}).Collect(t.Context(), Source{Target: "-oProxyCommand=x", Options: map[string]string{"known_hosts": t.TempDir() + "/k", "host_key": "accept-new"}},
		&cred1); err == nil || !strings.Contains(err.Error(), "non valido") {
		t.Errorf("host con trattino: %v", err)
	}
}

var cred1 = creds.Entry{Username: "u", Secret: "p"}
