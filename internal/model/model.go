// Package model definisce le entità di NetDesk.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package model

import (
	"encoding/json"
	"time"

	"netdesk/internal/ipaddr"
)

// AssetKind è il tipo di asset.
type AssetKind string

const (
	KindPhysical   AssetKind = "physical"
	KindVM         AssetKind = "vm"
	KindContainer  AssetKind = "container"
	KindNetDev     AssetKind = "netdev"
	KindHypervisor AssetKind = "hypervisor"
	KindUnknown    AssetKind = "unknown"
)

// AssetStatus è il ciclo di vita di un asset. Un asset non si cancella mai.
type AssetStatus string

const (
	StatusProvisional AssetStatus = "provisional"
	StatusActive      AssetStatus = "active"
	StatusStale       AssetStatus = "stale"
	StatusRetired     AssetStatus = "retired"
)

// NetworkOrigin indica da dove arriva una rete.
type NetworkOrigin string

const (
	OriginDeclared   NetworkOrigin = "declared"
	OriginImported   NetworkOrigin = "imported"
	OriginDiscovered NetworkOrigin = "discovered"
)

// Asset è una macchina fisica o virtuale, un apparato o un hypervisor.
type Asset struct {
	ID          string      `json:"id"`
	Kind        AssetKind   `json:"kind"`
	DisplayName string      `json:"display_name"`
	VMUUID      string      `json:"vm_uuid,omitempty"`
	BIOSUUID    string      `json:"bios_uuid,omitempty"`
	Serial      string      `json:"serial,omitempty"`
	OSFamily    string      `json:"os_family,omitempty"`
	OSName      string      `json:"os_name,omitempty"`
	OSVersion   string      `json:"os_version,omitempty"`
	Vendor      string      `json:"vendor,omitempty"`
	Model       string      `json:"model,omitempty"`
	Owner       string      `json:"owner,omitempty"`
	Status      AssetStatus `json:"status"`
	HostedOn    string      `json:"hosted_on,omitempty"`
	FirstSeen   time.Time   `json:"first_seen"`
	LastSeen    time.Time   `json:"last_seen"`
}

// Interface è una scheda di rete di un asset.
type Interface struct {
	ID         string `json:"id"`
	AssetID    string `json:"asset_id"`
	Name       string `json:"name,omitempty"`
	MAC        string `json:"mac,omitempty"`
	Kind       string `json:"kind,omitempty"`
	VLANID     int    `json:"vlan_id,omitempty"`
	MTU        int    `json:"mtu,omitempty"`
	OperStatus string `json:"oper_status,omitempty"`
}

// IPAddress è un indirizzo su un'interfaccia. Un'interfaccia ne ha zero o molti.
type IPAddress struct {
	ID          string        `json:"id"`
	InterfaceID string        `json:"interface_id"`
	Address     ipaddr.Addr   `json:"-"`
	AddressText string        `json:"address"`
	Family      ipaddr.Family `json:"family"`
	PrefixLen   int           `json:"prefix_len,omitempty"`
	NetworkID   string        `json:"network_id,omitempty"`
	Scope       ipaddr.Scope  `json:"scope"`
	IsPrimary   bool          `json:"is_primary"`
	Source      string        `json:"source"`
	FirstSeen   time.Time     `json:"first_seen"`
	LastSeen    time.Time     `json:"last_seen"`
}

// Network è una subnet o una VLAN.
type Network struct {
	ID      string        `json:"id" yaml:"-"`
	CIDR    string        `json:"cidr" yaml:"cidr"`
	Family  ipaddr.Family `json:"family" yaml:"-"`
	VLANID  int           `json:"vlan_id,omitempty" yaml:"vlan_id,omitempty"`
	VNI     int           `json:"vni,omitempty" yaml:"vni,omitempty"`
	Name    string        `json:"name,omitempty" yaml:"name,omitempty"`
	Site    string        `json:"site,omitempty" yaml:"site,omitempty"`
	Gateway string        `json:"gateway,omitempty" yaml:"gateway,omitempty"`
	Origin  NetworkOrigin `json:"origin" yaml:"origin,omitempty"`
}

// Scan è un'esecuzione di un collettore.
type Scan struct {
	ID         string          `json:"id"`
	Collector  string          `json:"collector"`
	Target     string          `json:"target"`
	Profile    string          `json:"profile,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	Status     string          `json:"status"`
	Stats      json.RawMessage `json:"stats,omitempty"`
}

// Observation è il dato grezzo come lo ha visto una sorgente.
type Observation struct {
	ScanID     string          `json:"scan_id"`
	Collector  string          `json:"collector"`
	TargetRef  string          `json:"target_ref"`
	Payload    json.RawMessage `json:"payload"`
	ObservedAt time.Time       `json:"observed_at"`
}

// Finding è un'incongruenza rilevata dalla riconciliazione.
type Finding struct {
	ID         string          `json:"id"`
	Rule       string          `json:"rule"`
	Severity   string          `json:"severity"`
	SubjectRef string          `json:"subject_ref"`
	Detail     json.RawMessage `json:"detail,omitempty"`
	OpenedAt   time.Time       `json:"opened_at"`
	ClosedAt   *time.Time      `json:"closed_at,omitempty"`
}

// IPFilter seleziona gli indirizzi in lettura: nessun dato viene scartato in raccolta.
type IPFilter struct {
	Family           ipaddr.Family // 0 = tutte
	Network          string        // CIDR, vuoto = tutte
	Scope            ipaddr.Scope  // vuoto = tutti
	IncludeLinkLocal bool          // di default i link-local sono esclusi
	AssetKind        AssetKind     // vuoto = tutti
	VLAN             int           // 0 = tutte; altrimenti rete con quella VLAN o scheda access/native in quella VLAN
	Limit            int
}
