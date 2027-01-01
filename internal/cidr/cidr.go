// Package cidr parses address ranges from outside sources (Redis, public blocklists)
// and holds the safety rules for what such a source may block.
package cidr

import "net/netip"

// Safety floors for BLOCK entries. A mistaken "0.0.0.0/0" or "10.0.0.0/4" in a shared
// list would otherwise cut off most of the Internet.
const (
	minBlockBitsV4 = 8
	minBlockBitsV6 = 16
)

// Parse reads a range or a bare address, which becomes a /32 or /128. Host bits are
// cleared. IPv4-mapped IPv6 (::ffff:a.b.c.d/n) is turned into IPv4, because that is
// where IPv4 packets are looked up.
func Parse(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	return p, p.IsValid()
}

// TooBroad reports whether an outside source may not block p because of its size:
// wider than /8 (IPv4) or /16 (IPv6).
func TooBroad(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < minBlockBitsV4
	}
	return p.Bits() < minBlockBitsV6
}

// reserved is address space that never identifies a sender on the public Internet, so
// a public list that names it is wrong for a host that uses it internally. IPv6 is
// handled the other way round in Reserved: everything outside 2000::/3 is reserved.
var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier NAT, also used by VPNs
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), // link-local, cloud metadata services
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"), // multicast, class E, broadcast
	netip.MustParsePrefix("2001:db8::/32"),
}

var globalV6 = netip.MustParsePrefix("2000::/3")

// Reserved reports whether p overlaps private, loopback, link-local, multicast or other
// reserved space.
func Reserved(p netip.Prefix) bool {
	if p.Addr().Is6() && !(p.Bits() >= globalV6.Bits() && globalV6.Contains(p.Addr())) {
		return true
	}
	for _, r := range reserved {
		if r.Overlaps(p) {
			return true
		}
	}
	return false
}
