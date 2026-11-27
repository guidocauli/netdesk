// Package collector definisce l'interfaccia comune dei collettori.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package collector

import (
	"context"
	"fmt"
	"sort"
	"time"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
)

// Source è una sorgente configurata.
type Source struct {
	Name       string            `yaml:"name"`
	Kind       string            `yaml:"kind"`   // proxmox, vsphere, nmap, snmp, ldap, dns, dhcp, opnsense
	Target     string            `yaml:"target"` // URL, CIDR, server
	Credential string            `yaml:"credential,omitempty"`
	Profile    string            `yaml:"profile,omitempty"`
	Insecure   bool              `yaml:"insecure_tls,omitempty"`
	CAFile     string            `yaml:"ca_file,omitempty"`
	Enabled    *bool             `yaml:"enabled,omitempty"`
	Options    map[string]string `yaml:"options,omitempty"`
}

// IsEnabled vale true se la sorgente non è disattivata esplicitamente.
func (s Source) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// FoundIP è un indirizzo trovato su un'interfaccia.
type FoundIP struct {
	Addr      ipaddr.Addr
	PrefixLen int
	Primary   bool
}

// FoundPortVLAN è l'appartenenza di una porta o scheda a una VLAN.
type FoundPortVLAN struct {
	VLAN int
	Mode string // access, tagged, native
}

// FoundInterface è un'interfaccia trovata.
type FoundInterface struct {
	Name string
	MAC  string
	Kind string
	IPs  []FoundIP
	// VLANs vale solo se VLANsKnown: una sorgente che non conosce le VLAN
	// non cancella quelle registrate da un'altra.
	VLANs      []FoundPortVLAN
	VLANsKnown bool
	Parent     string // interfaccia padre: port-channel, bond, scheda di una sottointerfaccia VLAN
}

// FoundVLAN è una VLAN definita su un apparato.
type FoundVLAN struct {
	ID   int
	Name string
}

// FoundVNI è un VNI VXLAN configurato su un VTEP.
type FoundVNI struct {
	VNI         int
	VLAN        int    // 0 se legato a un VRF (L3 VNI)
	VRF         string // per i VNI L3
	SourceIP    string // indirizzo del VTEP locale
	RemoteVTEPs []string
}

// FoundMLAG è lo stato MLAG di un apparato.
type FoundMLAG struct {
	DomainID       string
	PeerAddress    string
	PeerLink       string
	LocalInterface string
	State          string
}

// FoundService è una porta trovata su un indirizzo.
type FoundService struct {
	Addr    ipaddr.Addr
	Proto   string // tcp, udp
	Port    int
	State   string // open, filtered, ...
	Name    string
	Product string
	Version string
}

// FoundAsset è una macchina come la descrive la sorgente, già normalizzata.
type FoundAsset struct {
	Ref        string // riferimento stabile nella sorgente, es. proxmox:pve07/qemu/142
	Kind       string
	Name       string
	VMUUID     string
	OSName     string
	OSVersion  string
	OSAccuracy int    // 0-100 per le stime (nmap); 0 = dato dichiarato dalla sorgente
	HostRef    string // Ref dell'hypervisor che la ospita
	Interfaces []FoundInterface
	Services   []FoundService
	// VLAN e VNI definiti sull'asset; valgono solo se VLANsKnown / VNIsKnown.
	VLANs      []FoundVLAN
	VLANsKnown bool
	VNIs       []FoundVNI
	VNIsKnown  bool
	MLAG       *FoundMLAG
	MLAGKnown  bool // la sorgente sa se l'MLAG è attivo (nil + MLAGKnown = disattivato)
	// Scanned vale true per le sorgenti che vedono la macchina solo dalla rete
	// (nmap): l'asset si aggancia a uno noto per MAC o indirizzo, altrimenti
	// diventa provvisorio.
	Scanned bool
	// Packages è l'inventario dei pacchetti installati; vale solo se
	// PackagesKnown (una sorgente che non legge i pacchetti non lo cancella).
	// Ecosystem è la distribuzione per il confronto con i CVE (es. Debian:12),
	// vuoto se non supportata.
	Packages      []FoundPackage
	PackagesKnown bool
	Ecosystem     string
	Raw           any // dato grezzo, salvato in observation
}

// FoundPackage è un pacchetto installato.
type FoundPackage struct {
	Name          string
	Arch          string
	Version       string // [epoca:]versione[-release]
	Source        string // pacchetto sorgente (Debian, Ubuntu; per rpm dal SOURCERPM)
	SourceVersion string
}

// FoundDNSRecord è un record di zona.
type FoundDNSRecord struct {
	Server string
	Zone   string
	Name   string
	Type   string // A, AAAA, PTR, CNAME
	Value  string
	TTL    int
}

// FoundDirectory descrive la directory interrogata.
type FoundDirectory struct {
	Name   string // nome della sorgente
	Flavor string // ad, freeipa, openldap
	URL    string
	BaseDN string
}

// FoundDirectoryObject è un computer o host registrato in una directory.
type FoundDirectoryObject struct {
	DN        string
	CN        string
	FQDN      string
	OS        string
	OSVersion string
	Enabled   *bool // nil = la directory non lo indica
	LastLogon *time.Time
	MACs      []string
	IPs       []string
	Attrs     map[string][]string
}

// FoundLink è un collegamento L2 visto da un apparato: una sua porta e ciò
// che c'è dall'altra parte (un vicino LLDP/CDP o un MAC appreso).
type FoundLink struct {
	LocalRef   string // Ref dell'apparato che lo riporta
	LocalPort  string // nome della porta locale
	RemoteName string // sysName del vicino (LLDP/CDP)
	RemotePort string // porta del vicino
	RemoteMAC  string // chassis MAC del vicino o MAC appreso (FDB)
	RemoteIP   string // indirizzo di gestione del vicino
	Method     string // lldp, cdp, fdb
	VLAN       int
}

// FoundBinding è un'associazione IP-MAC (ARP, lease DHCP).
type FoundBinding struct {
	IP       ipaddr.Addr
	MAC      string
	Hostname string
}

// FoundNetwork è una rete importata da una sorgente (Proxmox SDN, OPNsense).
type FoundNetwork struct {
	CIDR    string
	Name    string
	VLANID  int
	VNI     int
	Gateway string
}

// ZoneSync indica una zona trasferita per intero: i record di quella zona non
// presenti nel trasferimento vanno rimossi.
type ZoneSync struct {
	Server string
	Zone   string
}

// Result è l'esito di una raccolta.
type Result struct {
	Assets     []FoundAsset
	DNSRecords []FoundDNSRecord
	Zones      []ZoneSync
	Networks   []FoundNetwork
	// Directory e DirObjects vengono da una ricerca completa: gli oggetti di
	// quella directory non più presenti vanno rimossi.
	Directory  *FoundDirectory
	DirObjects []FoundDirectoryObject
	// Links vengono da una lettura completa degli apparati in PolledRefs: i
	// collegamenti delle loro porte non più visti vanno rimossi.
	Links      []FoundLink
	PolledRefs []string
	// Bindings: associazioni IP-MAC; con BindingsUnknownIgnore gli IP
	// sconosciuti non diventano asset provvisori.
	Bindings              []FoundBinding
	BindingsUnknownIgnore bool
	Warnings              []string
}

// Collector raccoglie dati da una sorgente.
type Collector interface {
	Kind() string
	Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error)
}

var registry = map[string]Collector{}

// Register aggiunge un collettore al registro.
func Register(c Collector) { registry[c.Kind()] = c }

// Get restituisce il collettore per un tipo di sorgente.
func Get(kind string) (Collector, error) {
	c, ok := registry[kind]
	if !ok {
		return nil, fmt.Errorf("tipo di sorgente sconosciuto: %s", kind)
	}
	return c, nil
}

// Kinds elenca i collettori registrati.
func Kinds() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
