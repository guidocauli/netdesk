package collector

import (
	"context"
	"crypto/tls"
	"net/url"
	"testing"

	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"

	"netdesk/internal/creds"
)

func TestVSphereSimulator(t *testing.T) {
	m := simulator.VPX()
	m.Host = 2    // host standalone
	m.Machine = 3 // VM per host/cluster
	defer m.Remove()
	if err := m.Create(); err != nil {
		t.Fatal(err)
	}
	m.Service.TLS = new(tls.Config)                                           // il collettore accetta solo https
	m.Service.Listen = &url.URL{User: url.UserPassword("netdesk", "segreto")} // credenziali verificate
	s := m.Service.NewServer()
	defer s.Close()

	u := *s.URL
	user, pass := "netdesk", "segreto"
	u.User = nil
	src := Source{Name: "vc", Kind: "vsphere", Target: u.String(), Insecure: true}

	if _, err := (VSphere{}).Collect(context.Background(), src, &creds.Entry{Username: user, Secret: "sbagliata"}); err == nil {
		t.Error("login con password errata accettato")
	}
	res, err := VSphere{}.Collect(context.Background(), src, &creds.Entry{Username: user, Secret: pass})
	if err != nil {
		t.Fatal(err)
	}
	hosts, vms := 0, 0
	for _, a := range res.Assets {
		switch a.Kind {
		case "hypervisor":
			hosts++
		case "vm":
			vms++
			if a.HostRef == "" || a.VMUUID == "" || len(a.Interfaces) == 0 || a.Interfaces[0].MAC == "" {
				t.Errorf("VM incompleta: %+v", a)
			}
		}
	}
	wantHosts := len(m.Map().All("HostSystem"))
	wantVMs := len(m.Map().All("VirtualMachine"))
	if hosts != wantHosts || vms != wantVMs || vms == 0 {
		t.Errorf("host %d/%d, VM %d/%d", hosts, wantHosts, vms, wantVMs)
	}
}

func TestStdVLANAll(t *testing.T) {
	vm := mo.VirtualMachine{Config: &types.VirtualMachineConfigInfo{Hardware: types.VirtualHardware{Device: []types.BaseVirtualDevice{
		&types.VirtualVmxnet3{VirtualVmxnet: types.VirtualVmxnet{VirtualEthernetCard: types.VirtualEthernetCard{MacAddress: "00:50:56:00:00:09",
			VirtualDevice: types.VirtualDevice{Backing: &types.VirtualEthernetCardNetworkBackingInfo{
				VirtualDeviceDeviceBackingInfo: types.VirtualDeviceDeviceBackingInfo{DeviceName: "Trunk"}}}}}},
	}}}, Runtime: types.VirtualMachineRuntimeInfo{Host: &types.ManagedObjectReference{Value: "h"}}}
	fa := convertVM("v", vm, vsphereVLANs{std: map[string]map[string][]FoundPortVLAN{"h": {"Trunk": stdVLAN(4095)}}})
	if fi := fa.Interfaces[0]; fi.Kind != "vgt" || len(fi.VLANs) != 0 || !fi.VLANsKnown {
		t.Errorf("VLAN 4095 (VGT): %+v", fi)
	}
}

func TestConvertVMAllAddresses(t *testing.T) {
	vm := mo.VirtualMachine{
		ManagedEntity: mo.ManagedEntity{Name: "galaxy02"},
		Config: &types.VirtualMachineConfigInfo{Uuid: "4211ABCD-0000-0000-0000-000000000001",
			Hardware: types.VirtualHardware{Device: []types.BaseVirtualDevice{
				&types.VirtualVmxnet3{VirtualVmxnet: types.VirtualVmxnet{VirtualEthernetCard: types.VirtualEthernetCard{MacAddress: "00:50:56:AA:00:01",
					VirtualDevice: types.VirtualDevice{DeviceInfo: &types.Description{Label: "Network adapter 1"}}}}},
				&types.VirtualVmxnet3{VirtualVmxnet: types.VirtualVmxnet{VirtualEthernetCard: types.VirtualEthernetCard{MacAddress: "00:50:56:AA:00:02"}}},
			}}},
		Guest: &types.GuestInfo{GuestFullName: "Debian GNU/Linux 13", Net: []types.GuestNicInfo{{
			MacAddress: "00:50:56:aa:00:01", Network: "VM Network",
			IpConfig: &types.NetIpConfigInfo{IpAddress: []types.NetIpConfigInfoIpAddress{
				{IpAddress: "10.20.0.5", PrefixLength: 24},
				{IpAddress: "10.20.0.6", PrefixLength: 24},
				{IpAddress: "2001:db8:20::5", PrefixLength: 64},
				{IpAddress: "fe80::250:56ff:feaa:1", PrefixLength: 64},
			}},
			IpAddress: []string{"10.20.0.5"},
		}}},
	}
	vm.Self = types.ManagedObjectReference{Type: "VirtualMachine", Value: "vm-42"}
	vm.Runtime.Host = &types.ManagedObjectReference{Type: "HostSystem", Value: "host-1"}
	vm.Config.Hardware.Device[0].(*types.VirtualVmxnet3).Backing = &types.VirtualEthernetCardNetworkBackingInfo{
		VirtualDeviceDeviceBackingInfo: types.VirtualDeviceDeviceBackingInfo{DeviceName: "Servizi"}}
	vm.Config.Hardware.Device[1].(*types.VirtualVmxnet3).Backing = &types.VirtualEthernetCardDistributedVirtualPortBackingInfo{
		Port: types.DistributedVirtualSwitchPortConnection{PortgroupKey: "dvportgroup-7"}}
	vl := vsphereVLANs{
		std: map[string]map[string][]FoundPortVLAN{"host-1": {"Servizi": stdVLAN(1009)}},
		dv:  map[string][]FoundPortVLAN{},
	}
	trunk := &types.VMwareDVSPortSetting{Vlan: &types.VmwareDistributedVirtualSwitchTrunkVlanSpec{
		VlanId: []types.NumericRange{{Start: 10, End: 12}, {Start: 20, End: 20}}}}
	vl.dv["dvportgroup-7"], _ = dvVLAN(trunk)
	fa := convertVM("vsphere:vc", vm, vl)
	if fa.Ref != "vsphere:vc/vm/vm-42" || fa.VMUUID != "4211abcd-0000-0000-0000-000000000001" || fa.OSName != "Debian GNU/Linux 13" {
		t.Errorf("VM: %+v", fa)
	}
	if len(fa.Interfaces) != 2 {
		t.Fatalf("attese 2 schede (una senza IP), %d", len(fa.Interfaces))
	}
	if n := len(fa.Interfaces[0].IPs); n != 4 {
		t.Errorf("attesi 4 indirizzi senza duplicati, %d", n)
	}
	if v := fa.Interfaces[0].VLANs; len(v) != 1 || v[0].VLAN != 1009 || v[0].Mode != "access" {
		t.Errorf("port group standard: %+v", v)
	}
	if v := fa.Interfaces[1].VLANs; len(v) != 4 || v[0].Mode != "tagged" || !fa.Interfaces[1].VLANsKnown {
		t.Errorf("port group distribuito trunk: %+v", v)
	}
	if fa.Interfaces[0].Name != "Network adapter 1" {
		t.Errorf("nome della scheda: %q", fa.Interfaces[0].Name)
	}
	if !fa.Interfaces[0].IPs[0].Primary {
		t.Error("primo indirizzo non marcato primario")
	}
}
