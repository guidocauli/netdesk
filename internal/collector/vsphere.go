// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// VSphere raccoglie host ESXi e VM da vCenter o da un singolo ESXi, con tutti
// gli indirizzi riportati dai VMware Tools (guest.net).
//
// Target: https://vcenter.dominio/sdk. Credenziale: utente e password di un
// account con ruolo in sola lettura. Certificato: ca_file o insecure_tls.
type VSphere struct{}

func init() { Register(VSphere{}) }

func (VSphere) Kind() string { return "vsphere" }

var vmProps = []string{"name", "config.uuid", "config.template", "config.guestFullName", "config.hardware.device",
	"guest.net", "guest.guestFullName", "guest.hostName", "runtime.host", "runtime.powerState"}

var hostProps = []string{"name", "summary.hardware", "config.network.vnic", "config.network.portgroup", "runtime.connectionState"}

// vsphereVLANs raccoglie le VLAN dei port group: standard per host e nome,
// distribuiti per chiave.
type vsphereVLANs struct {
	std map[string]map[string][]FoundPortVLAN // host -> nome port group
	dv  map[string][]FoundPortVLAN            // chiave del port group distribuito
}

// stdVLAN: 0 = nessuna VLAN, 1-4094 = VLAN non taggata verso la VM, 4095 = tutte taggate.
func stdVLAN(id int32) []FoundPortVLAN {
	switch {
	case id >= 1 && id <= 4094:
		return []FoundPortVLAN{{VLAN: int(id), Mode: "access"}}
	case id == 4095:
		return []FoundPortVLAN{{VLAN: 4095}} // segnaposto: "tutte", espanso dal chiamante
	}
	return nil
}

func dvVLAN(cfg types.BaseDVPortSetting) ([]FoundPortVLAN, bool) {
	s, ok := cfg.(*types.VMwareDVSPortSetting)
	if !ok || s.Vlan == nil {
		return nil, false
	}
	switch v := s.Vlan.(type) {
	case *types.VmwareDistributedVirtualSwitchVlanIdSpec:
		if v.VlanId >= 1 && v.VlanId <= 4094 {
			return []FoundPortVLAN{{VLAN: int(v.VlanId), Mode: "access"}}, true
		}
		return nil, true
	case *types.VmwareDistributedVirtualSwitchTrunkVlanSpec:
		var out []FoundPortVLAN
		for _, r := range v.VlanId {
			for id := r.Start; id <= r.End && id <= 4094; id++ {
				if id >= 1 {
					out = append(out, FoundPortVLAN{VLAN: int(id), Mode: "tagged"})
				}
			}
		}
		return out, true
	}
	return nil, false // VLAN private: non rappresentate
}

// Collect si collega, legge host e VM e si disconnette.
func (VSphere) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	if cred == nil || cred.Username == "" {
		return nil, errors.New("vsphere: serve una credenziale (utente e password)")
	}
	u, err := soap.ParseURL(src.Target)
	if err != nil || u == nil || u.Scheme != "https" {
		return nil, fmt.Errorf("vsphere: target non valido %q (atteso https://vcenter/sdk)", src.Target)
	}
	u.User = url.UserPassword(cred.Username, cred.Secret)
	sc := soap.NewClient(u, src.Insecure)
	if src.CAFile != "" {
		if err := sc.SetRootCAs(src.CAFile); err != nil {
			return nil, fmt.Errorf("vsphere: ca_file: %w", err)
		}
	}
	sc.Timeout = 60 * time.Second
	vc, err := vim25.NewClient(ctx, sc)
	if err != nil {
		return nil, fmt.Errorf("vsphere: connessione: %w", err)
	}
	sm := session.NewManager(vc)
	if err := sm.Login(ctx, u.User); err != nil {
		return nil, fmt.Errorf("vsphere: login come %s: %w", cred.Username, err)
	}
	defer sm.Logout(context.Background())
	return collectVSphere(ctx, vc, src)
}

func collectVSphere(ctx context.Context, vc *vim25.Client, src Source) (*Result, error) {
	m := view.NewManager(vc)
	v, err := m.CreateContainerView(ctx, vc.ServiceContent.RootFolder, []string{"HostSystem", "VirtualMachine"}, true)
	if err != nil {
		return nil, fmt.Errorf("vsphere: vista: %w", err)
	}
	defer v.Destroy(context.Background())

	var hosts []mo.HostSystem
	if err := v.Retrieve(ctx, []string{"HostSystem"}, hostProps, &hosts); err != nil {
		return nil, fmt.Errorf("vsphere: host: %w", err)
	}
	var vms []mo.VirtualMachine
	if err := v.Retrieve(ctx, []string{"VirtualMachine"}, vmProps, &vms); err != nil {
		return nil, fmt.Errorf("vsphere: VM: %w", err)
	}
	vl := vsphereVLANs{std: map[string]map[string][]FoundPortVLAN{}, dv: map[string][]FoundPortVLAN{}}
	for _, h := range hosts {
		if h.Config == nil || h.Config.Network == nil {
			continue
		}
		m := map[string][]FoundPortVLAN{}
		for _, pg := range h.Config.Network.Portgroup {
			m[pg.Spec.Name] = stdVLAN(pg.Spec.VlanId)
		}
		vl.std[h.Self.Value] = m
	}
	// Port group distribuiti: in un ESXi senza vCenter non esistono, si ignora l'errore.
	dvView, err := m.CreateContainerView(ctx, vc.ServiceContent.RootFolder, []string{"DistributedVirtualPortgroup"}, true)
	if err == nil {
		var pgs []mo.DistributedVirtualPortgroup
		if err := dvView.Retrieve(ctx, []string{"DistributedVirtualPortgroup"}, []string{"key", "config.defaultPortConfig"}, &pgs); err == nil {
			for _, pg := range pgs {
				if v, ok := dvVLAN(pg.Config.DefaultPortConfig); ok {
					vl.dv[pg.Key] = v
				}
			}
		}
		dvView.Destroy(context.Background())
	}
	prefix := "vsphere:" + src.Name
	res := &Result{}
	for _, h := range hosts {
		res.Assets = append(res.Assets, convertHost(prefix, h))
		if h.Runtime.ConnectionState != "" && h.Runtime.ConnectionState != types.HostSystemConnectionStateConnected {
			res.Warnings = append(res.Warnings, fmt.Sprintf("host %s: %s", h.Name, h.Runtime.ConnectionState))
		}
	}
	for _, vm := range vms {
		if vm.Config != nil && vm.Config.Template {
			continue
		}
		res.Assets = append(res.Assets, convertVM(prefix, vm, vl))
	}
	return res, nil
}

func convertHost(prefix string, h mo.HostSystem) FoundAsset {
	fa := FoundAsset{Ref: prefix + "/host/" + h.Self.Value, Kind: "hypervisor", Name: h.Name, Raw: map[string]any{"name": h.Name}}
	if hw := h.Summary.Hardware; hw != nil {
		fa.Raw = map[string]any{"name": h.Name, "vendor": hw.Vendor, "model": hw.Model, "uuid": hw.Uuid}
	}
	if h.Config != nil && h.Config.Network != nil {
		for _, vn := range h.Config.Network.Vnic {
			if vn.Spec.Ip == nil {
				continue
			}
			fi := FoundInterface{Name: vn.Device, MAC: strings.ToLower(vn.Spec.Mac), Kind: "vmkernel"}
			if a, _, err := ipaddr.Parse(vn.Spec.Ip.IpAddress); err == nil {
				fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: maskLen(vn.Spec.Ip.SubnetMask)})
			}
			if v6 := vn.Spec.Ip.IpV6Config; v6 != nil {
				for _, a6 := range v6.IpV6Address {
					if a, _, err := ipaddr.Parse(a6.IpAddress); err == nil {
						fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: int(a6.PrefixLength)})
					}
				}
			}
			fa.Interfaces = append(fa.Interfaces, fi)
		}
	}
	markPrimary(fa.Interfaces)
	return fa
}

// convertVM converte una VM con tutte le sue schede e tutti i loro indirizzi.
// Le schede note solo dall'hardware (VM spenta o senza VMware Tools) restano,
// senza indirizzi.
func convertVM(prefix string, vm mo.VirtualMachine, vl vsphereVLANs) FoundAsset {
	host := ""
	if vm.Runtime.Host != nil {
		host = vm.Runtime.Host.Value
	}
	fa := FoundAsset{Ref: prefix + "/vm/" + vm.Self.Value, Kind: "vm", Name: vm.Name,
		Raw: map[string]any{"name": vm.Name, "power": vm.Runtime.PowerState}}
	if vm.Runtime.Host != nil {
		fa.HostRef = prefix + "/host/" + vm.Runtime.Host.Value
	}
	var hwNICs []FoundInterface
	if vm.Config != nil {
		fa.VMUUID = strings.ToLower(vm.Config.Uuid)
		fa.OSName = vm.Config.GuestFullName
		for _, d := range vm.Config.Hardware.Device {
			if card, ok := d.(types.BaseVirtualEthernetCard); ok {
				c := card.GetVirtualEthernetCard()
				name := ""
				if c.DeviceInfo != nil {
					name = c.DeviceInfo.GetDescription().Label
				}
				fi := FoundInterface{Name: name, MAC: strings.ToLower(c.MacAddress), Kind: "virtual"}
				switch b := c.Backing.(type) {
				case *types.VirtualEthernetCardNetworkBackingInfo:
					if pgs, ok := vl.std[host]; ok {
						if v, ok := pgs[b.DeviceName]; ok {
							fi.VLANsKnown = true
							if len(v) == 1 && v[0].VLAN == 4095 {
								fi.Kind = "vgt" // tutte le VLAN, taggate dal guest
							} else {
								fi.VLANs = v
							}
						}
					}
				case *types.VirtualEthernetCardDistributedVirtualPortBackingInfo:
					if v, ok := vl.dv[b.Port.PortgroupKey]; ok {
						fi.VLANs, fi.VLANsKnown = v, true
					}
				}
				hwNICs = append(hwNICs, fi)
			}
		}
	}
	if vm.Guest != nil {
		if vm.Guest.GuestFullName != "" {
			fa.OSName = vm.Guest.GuestFullName
		}
		var guestNICs []FoundInterface
		for _, n := range vm.Guest.Net {
			// Il nome viene dall'etichetta hardware ("Network adapter 1"): il nome
			// della rete può essere uguale per più schede.
			fi := FoundInterface{MAC: strings.ToLower(n.MacAddress), Kind: "virtual"}
			seen := map[string]bool{}
			if n.IpConfig != nil {
				for _, ip := range n.IpConfig.IpAddress {
					if a, _, err := ipaddr.Parse(ip.IpAddress); err == nil && a.Scope != ipaddr.ScopeLoopback && !seen[a.String()] {
						seen[a.String()] = true
						fi.IPs = append(fi.IPs, FoundIP{Addr: a, PrefixLen: int(ip.PrefixLength)})
					}
				}
			}
			for _, s := range n.IpAddress { // campo storico, senza prefisso
				if a, _, err := ipaddr.Parse(s); err == nil && a.Scope != ipaddr.ScopeLoopback && !seen[a.String()] {
					seen[a.String()] = true
					fi.IPs = append(fi.IPs, FoundIP{Addr: a})
				}
			}
			guestNICs = append(guestNICs, fi)
		}
		markPrimary(guestNICs)
		hwNICs = mergeNICs(hwNICs, guestNICs)
	}
	fa.Interfaces = hwNICs
	return fa
}
