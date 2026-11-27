package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

const agentJSON = `[
 {"name":"lo","hardware-address":"00:00:00:00:00:00","ip-addresses":[{"ip-address":"127.0.0.1","ip-address-type":"ipv4","prefix":8},{"ip-address":"::1","ip-address-type":"ipv6","prefix":128}]},
 {"name":"eth0","hardware-address":"BC:24:11:AA:BB:CC","ip-addresses":[
   {"ip-address":"10.10.5.20","ip-address-type":"ipv4","prefix":24},
   {"ip-address":"10.10.5.21","ip-address-type":"ipv4","prefix":24},
   {"ip-address":"2001:db8:10::20","ip-address-type":"ipv6","prefix":64},
   {"ip-address":"fe80::be24:11ff:feaa:bbcc","ip-address-type":"ipv6","prefix":64}]},
 {"name":"eth1","hardware-address":"bc:24:11:00:00:01","ip-addresses":[{"ip-address":"192.168.100.4","ip-address-type":"ipv4","prefix":24}]}
]`

func TestGuestAgentAllAddresses(t *testing.T) {
	ifs, err := ParseGuestAgentInterfaces(json.RawMessage(agentJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(ifs) != 2 {
		t.Fatalf("attese 2 interfacce (lo escluso), trovate %d", len(ifs))
	}
	if n := len(ifs[0].IPs); n != 4 {
		t.Fatalf("eth0: attesi 4 indirizzi, trovati %d", n)
	}
	if ifs[0].MAC != "bc:24:11:aa:bb:cc" {
		t.Errorf("MAC non normalizzato: %s", ifs[0].MAC)
	}
	primaries := 0
	for _, i := range ifs {
		for _, ip := range i.IPs {
			if ip.Primary {
				primaries++
			}
		}
	}
	if primaries != 1 || !ifs[0].IPs[0].Primary {
		t.Errorf("atteso un solo primario, il primo di eth0")
	}
	if ifs[0].IPs[3].Addr.Scope != ipaddr.ScopeLinkLocal {
		t.Errorf("il link-local deve essere registrato e marcato")
	}
}

func TestProxmoxCollectAgainstFakeAPI(t *testing.T) {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, data string) { w.Write([]byte(`{"data":` + data + `}`)) }
	mux.HandleFunc("/api2/json/nodes", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "PVEAPIToken=netdesk@pve!ro=") {
			w.WriteHeader(401)
			return
		}
		reply(w, `[{"node":"pve07","status":"online"}]`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/qemu", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `[{"vmid":142,"name":"galaxy01","status":"running"},{"vmid":143,"name":"spenta","status":"stopped"},{"vmid":9000,"name":"tpl-debian","status":"stopped","template":1}]`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/network", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `[{"iface":"vmbr0","type":"bridge","cidr":"10.10.0.7/24","address":"10.10.0.7","cidr6":"2001:db8:0::7/64","bridge_ports":"bond0"},
			{"iface":"eno1","type":"eth"},{"iface":"eno2","type":"eth"},{"iface":"bond0","type":"bond","slaves":"eno1 eno2"},
			{"iface":"vmbr0.1008","type":"vlan","cidr":"10.100.8.7/24"},
			{"iface":"ceph1688","type":"vlan","vlan-id":"1688","vlan-raw-device":"bond0"}]`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/lxc", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `[{"vmid":200,"name":"dns01","status":"running"}]`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/lxc/200/config", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"ostype":"debian","net0":"name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:02:00,ip=10.10.5.53/24,type=veth"}`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/lxc/200/interfaces", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `[{"name":"lo","hwaddr":"00:00:00:00:00:00","inet":"127.0.0.1/8"},{"name":"eth0","hwaddr":"bc:24:11:00:02:00","inet":"10.10.5.53/24","inet6":"2001:db8:10::53/64"}]`)
	})
	mux.HandleFunc("/api2/json/cluster/sdn/vnets", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `[{"vnet":"vnet1008","zone":"zvlan","tag":1008,"alias":"ceph"},{"vnet":"vxnet1","zone":"zvx","tag":100001}]`)
	})
	mux.HandleFunc("/api2/json/cluster/sdn/zones", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `[{"zone":"zvlan","type":"vlan"},{"zone":"zvx","type":"vxlan"}]`)
	})
	mux.HandleFunc("/api2/json/cluster/sdn/vnets/vxnet1/subnets", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `[{"cidr":"10.200.0.0/24"}]`)
	})
	mux.HandleFunc("/api2/json/cluster/sdn/vnets/vnet1008/subnets", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `[{"cidr":"10.100.8.0/24","gateway":"10.100.8.1"}]`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/qemu/142/config", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"smbios1":"uuid=0B4F3C52-6A3E-4E2B-9F27-1C2D3E4F5A6B","net0":"virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,tag=1009","net1":"virtio=BC:24:11:00:00:01,bridge=vmbr1,trunks=10;20-22"}`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/qemu/143/config", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"net0":"virtio=BC:24:11:00:00:99,bridge=vmbr0"}`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/qemu/142/agent/network-get-interfaces", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"result":`+agentJSON+`}`)
	})
	mux.HandleFunc("/api2/json/nodes/pve07/qemu/142/agent/get-osinfo", func(w http.ResponseWriter, r *http.Request) {
		reply(w, `{"result":{"pretty-name":"Debian GNU/Linux 13 (trixie)","version-id":"13"}}`)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	res, err := Proxmox{}.Collect(context.Background(),
		Source{Name: "pve", Kind: "proxmox", Target: srv.URL, Insecure: true},
		&creds.Entry{Kind: "proxmox", Username: "netdesk@pve!ro", Secret: "s3cr3t"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Assets) != 4 {
		t.Fatalf("attesi 4 asset (nodo, 2 VM, 1 container; template escluso), trovati %d", len(res.Assets))
	}
	node := res.Assets[0]
	nif := map[string]FoundInterface{}
	for _, fi := range node.Interfaces {
		nif[fi.Name] = fi
	}
	if node.Ref != "proxmox:pve/node/pve07" || len(node.Interfaces) != 6 || len(nif["vmbr0"].IPs) != 2 {
		t.Errorf("nodo inatteso: %+v", node)
	}
	if nif["eno1"].Parent != "bond0" || nif["bond0"].Parent != "vmbr0" {
		t.Errorf("gerarchia eno1 -> bond0 -> vmbr0: %q %q", nif["eno1"].Parent, nif["bond0"].Parent)
	}
	if v := nif["vmbr0.1008"]; v.Parent != "vmbr0" || len(v.VLANs) != 1 || v.VLANs[0].VLAN != 1008 {
		t.Errorf("vmbr0.1008: %+v", v)
	}
	if v := nif["ceph1688"]; v.Parent != "bond0" || len(v.VLANs) != 1 || v.VLANs[0].VLAN != 1688 {
		t.Errorf("ceph1688: %+v", v)
	}
	vm := res.Assets[1]
	if vm.Ref != "proxmox:pve/qemu/142" || vm.VMUUID != "0b4f3c52-6a3e-4e2b-9f27-1c2d3e4f5a6b" || vm.OSName == "" || vm.HostRef != node.Ref {
		t.Errorf("VM inattesa: %+v", vm)
	}
	ct := res.Assets[3]
	if ct.Kind != "container" || ct.Ref != "proxmox:pve/lxc/200" || len(ct.Interfaces) != 1 || len(ct.Interfaces[0].IPs) != 2 {
		t.Errorf("container inatteso: %+v", ct)
	}
	if len(res.Networks) != 2 || res.Networks[0].VLANID != 1008 || res.Networks[1].VNI != 100001 || res.Networks[1].VLANID != 0 {
		t.Errorf("reti SDN (tag = VLAN nelle zone vlan, VNI nelle zone vxlan): %+v", res.Networks)
	}
	vmVLAN := map[string][]FoundPortVLAN{}
	for _, fi := range vm.Interfaces {
		if !fi.VLANsKnown {
			t.Errorf("le VLAN della VM vengono dalla configurazione: %s", fi.Name)
		}
		vmVLAN[fi.MAC] = fi.VLANs
	}
	if v := vmVLAN["bc:24:11:aa:bb:cc"]; len(v) != 1 || v[0].VLAN != 1009 || v[0].Mode != "access" {
		t.Errorf("tag=1009: %+v", v)
	}
	if v := vmVLAN["bc:24:11:00:00:01"]; len(v) != 4 || v[0].Mode != "tagged" {
		t.Errorf("trunks=10;20-22: %+v", v)
	}
	total := 0
	for _, i := range vm.Interfaces {
		total += len(i.IPs)
	}
	if total != 5 {
		t.Errorf("attesi 5 indirizzi sulla VM accesa, trovati %d", total)
	}
	off := res.Assets[2]
	if len(off.Interfaces) != 1 || off.Interfaces[0].MAC != "bc:24:11:00:00:99" {
		t.Errorf("la VM spenta deve avere la scheda dalla configurazione: %+v", off.Interfaces)
	}
}
