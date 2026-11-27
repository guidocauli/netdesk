// Package ipaddr normalizza gli indirizzi IP per NetDesk.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
//
// Ogni indirizzo è salvato in 16 byte (IPv4 come IPv4-mapped) insieme alla
// famiglia, così il confronto byte a byte e i filtri "IP dentro una rete"
// funzionano allo stesso modo in SQLite, MySQL/MariaDB e PostgreSQL.
package ipaddr

import (
	"fmt"
	"net/netip"
)

// Family è la famiglia dell'indirizzo: 4 o 6.
type Family int

const (
	V4 Family = 4
	V6 Family = 6
)

// Scope classifica l'ambito di un indirizzo.
type Scope string

const (
	ScopeGlobal    Scope = "global"
	ScopeLinkLocal Scope = "link-local"
	ScopeULA       Scope = "ula"
	ScopeLoopback  Scope = "loopback"
	ScopePrivate   Scope = "private"
)

// Addr è un indirizzo normalizzato.
type Addr struct {
	IP     netip.Addr // forma canonica (IPv4 non mappato)
	Family Family
	Scope  Scope
}

// Parse accetta un indirizzo testuale, anche con zona (fe80::1%eth0) o
// con prefisso (10.0.0.5/24), e lo normalizza.
func Parse(s string) (Addr, int, error) {
	prefixLen := -1
	var ip netip.Addr
	if p, err := netip.ParsePrefix(s); err == nil {
		ip = p.Addr()
		prefixLen = p.Bits()
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return Addr{}, -1, fmt.Errorf("indirizzo non valido %q: %w", s, err)
		}
		ip = a
	}
	ip = ip.WithZone("").Unmap()
	return FromNetip(ip), prefixLen, nil
}

// FromNetip costruisce un Addr da un netip.Addr.
func FromNetip(ip netip.Addr) Addr {
	ip = ip.WithZone("").Unmap()
	a := Addr{IP: ip, Family: V6}
	if ip.Is4() {
		a.Family = V4
	}
	a.Scope = scopeOf(ip)
	return a
}

func scopeOf(ip netip.Addr) Scope {
	switch {
	case ip.IsLoopback():
		return ScopeLoopback
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return ScopeLinkLocal
	case ip.Is6() && ip.IsPrivate(): // fc00::/7
		return ScopeULA
	case ip.Is4() && ip.IsPrivate():
		return ScopePrivate
	default:
		return ScopeGlobal
	}
}

// Bytes16 restituisce la forma a 16 byte (IPv4-mapped per IPv4).
func (a Addr) Bytes16() []byte {
	b := a.IP.As16()
	return b[:]
}

// String restituisce la forma testuale canonica.
func (a Addr) String() string { return a.IP.String() }

// FromBytes16 ricostruisce un indirizzo dalla forma a 16 byte.
func FromBytes16(b []byte) (Addr, error) {
	if len(b) != 16 {
		return Addr{}, fmt.Errorf("attesi 16 byte, ricevuti %d", len(b))
	}
	var arr [16]byte
	copy(arr[:], b)
	return FromNetip(netip.AddrFrom16(arr)), nil
}

// Range restituisce il primo e l'ultimo indirizzo di una rete, entrambi in
// forma a 16 byte, per i filtri BETWEEN nei database senza tipi di rete.
func Range(p netip.Prefix) (start, end []byte) {
	p = p.Masked()
	first := p.Addr().Unmap()
	bits := p.Bits()
	b := first.As16()
	s := make([]byte, 16)
	copy(s, b[:])
	offset := 0
	if first.Is4() {
		offset = 96 // i primi 96 bit sono il prefisso ::ffff:
	}
	e := make([]byte, 16)
	copy(e, s)
	for i := offset + bits; i < 128; i++ {
		e[i/8] |= 1 << (7 - uint(i%8))
	}
	return s, e
}

// ParsePrefix interpreta una rete in notazione CIDR.
func ParsePrefix(s string) (netip.Prefix, Family, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, 0, fmt.Errorf("rete non valida %q: %w", s, err)
	}
	if p.Addr().Is4() {
		return p.Masked(), V4, nil
	}
	return p.Masked(), V6, nil
}
