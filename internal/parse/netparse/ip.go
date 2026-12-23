// Package netparse contains pure, OS-independent parsers and classifiers:
// IP classification (fake-IP / CGNAT / private), proxy environment handling,
// `ps` output parsing and `lsof` output parsing. Nothing here executes a
// command, so every function is unit-testable on any platform.
package netparse

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
)

// IPCategory is the coarse classification of an address.
type IPCategory string

const (
	CatPublic   IPCategory = "public"
	CatFakeIP   IPCategory = "fake-ip"
	CatCGNAT    IPCategory = "cgnat"
	CatPrivate  IPCategory = "private"
	CatLoopback IPCategory = "loopback"
	CatLinkLoc  IPCategory = "link-local"
	CatReserved IPCategory = "reserved"
	CatInvalid  IPCategory = "invalid"
)

// Classification is the result of Classify.
type Classification struct {
	Category IPCategory `json:"category"`
	Reason   string     `json:"reason,omitempty"`
	Vendor   string     `json:"vendor,omitempty"`
}

// IsFakeIP reports whether the category is the fake-IP bucket.
func (c Classification) IsFakeIP() bool { return c.Category == CatFakeIP }

// fakeIPRange is a well-known fake-IP / virtual-address block plus the tooling
// that typically hands it out.
type fakeIPRange struct {
	cidr   string
	vendor string
}

// builtinFakeIPRanges lists the address blocks that proxy clients use to
// synthesise DNS answers. The first entry is the Clash/Mihomo/Surge default and
// is also the RFC 2544 benchmarking block, which is why it is safe to treat as
// "not a real internet destination".
//
// Extra ranges can be supplied at runtime with AddFakeIPRange (CLI flag
// --fakeip-range) because some clients pick arbitrary reserved blocks.
var builtinFakeIPRanges = []fakeIPRange{
	{"198.18.0.0/15", "Clash / Mihomo / Surge fake-ip-range (RFC 2544 benchmarking block)"},
	{"198.18.0.0/16", "Clash / Mihomo / Surge fake-ip-range"},
	{"240.0.0.0/4", "reserved class-E block, used as fake-ip by some clients"},
	{"192.0.0.0/24", "IETF protocol assignments block, used as fake-ip by some clients"},
	// IPv6 fake-ip: mihomo defaults to fc00::/18, sing-box ships
	// fdfe:dcba:9876::/96. Without these a dual-stack TUN answer looks like a
	// real public IPv6 address and every fake-ip rule silently misfires.
	{"fc00::/18", "Mihomo / Clash default IPv6 fake-ip-range"},
	{"fdfe:dcba:9876::/96", "sing-box default IPv6 fake-ip-range"},
}

// cgnatRange is RFC 6598 shared address space, used by Tailscale and carrier
// NAT. It is NOT a fake-IP block: it is a real overlay/ISP address.
const cgnatRange = "100.64.0.0/10"

type parsedRange struct {
	net    *net.IPNet
	vendor string
}

var (
	mu             sync.RWMutex
	parsedFakeIP   []parsedRange
	parsedCGNAT    = mustCIDR(cgnatRange)
	parsedPriv     = mustCIDRs("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
	parsedLoopback = mustCIDRs("127.0.0.0/8")
	parsedLinkLoc  = mustCIDRs("169.254.0.0/16", "fe80::/10")
	parsedReserved = mustCIDRs("0.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "255.255.255.255/32", "::/128", "2001:db8::/32", "fc00::/7", "ff00::/8")
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("netparse: bad CIDR " + s + ": " + err.Error())
	}
	return n
}

func mustCIDRs(list ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, s := range list {
		out = append(out, mustCIDR(s))
	}
	return out
}

func init() {
	for _, r := range builtinFakeIPRanges {
		addFakeIPRangeLocked(r.cidr, r.vendor)
	}
}

func addFakeIPRangeLocked(cidr, vendor string) bool {
	_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return false
	}
	for _, existing := range parsedFakeIP {
		if existing.net.String() == n.String() {
			return true
		}
	}
	parsedFakeIP = append(parsedFakeIP, parsedRange{net: n, vendor: vendor})
	return true
}

// AddFakeIPRange registers an extra fake-IP range at runtime. It returns an
// error when the CIDR cannot be parsed.
func AddFakeIPRange(cidr, vendor string) error {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return fmt.Errorf("empty fake-ip range")
	}
	mu.Lock()
	defer mu.Unlock()
	if !addFakeIPRangeLocked(cidr, vendor) {
		return fmt.Errorf("invalid fake-ip range %q", cidr)
	}
	return nil
}

// FakeIPRanges returns the currently registered fake-IP ranges, sorted.
func FakeIPRanges() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(parsedFakeIP))
	for _, r := range parsedFakeIP {
		out = append(out, r.net.String())
	}
	sort.Strings(out)
	return out
}

// Classify buckets an IP address and explains why.
func Classify(ip net.IP) Classification {
	if ip == nil {
		return Classification{Category: CatInvalid, Reason: "nil address"}
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if parsedLoopback[0].Contains(ip) {
		return Classification{Category: CatLoopback, Reason: "127.0.0.0/8 loopback"}
	}
	mu.RLock()
	ranges := parsedFakeIP
	mu.RUnlock()
	for _, r := range ranges {
		if r.net.Contains(ip) {
			return Classification{
				Category: CatFakeIP,
				Reason:   fmt.Sprintf("%s is inside %s", ip, r.net.String()),
				Vendor:   r.vendor,
			}
		}
	}
	if parsedCGNAT.Contains(ip) {
		return Classification{
			Category: CatCGNAT,
			Reason:   fmt.Sprintf("%s is inside %s (RFC 6598 shared space)", ip, parsedCGNAT),
			Vendor:   "Tailscale / carrier NAT",
		}
	}
	for _, n := range parsedPriv {
		if n.Contains(ip) {
			return Classification{Category: CatPrivate, Reason: fmt.Sprintf("%s is inside %s", ip, n)}
		}
	}
	for _, n := range parsedLinkLoc {
		if n.Contains(ip) {
			return Classification{Category: CatLinkLoc, Reason: fmt.Sprintf("%s is inside %s", ip, n)}
		}
	}
	for _, n := range parsedReserved {
		if n.Contains(ip) {
			return Classification{Category: CatReserved, Reason: fmt.Sprintf("%s is inside %s", ip, n)}
		}
	}
	return Classification{Category: CatPublic, Reason: "globally routable"}
}

// ClassifyString is a convenience wrapper around Classify.
func ClassifyString(s string) Classification {
	return Classify(net.ParseIP(strings.TrimSpace(s)))
}

// IsFakeIPString reports whether the textual address is a known fake-IP.
func IsFakeIPString(s string) bool { return ClassifyString(s).IsFakeIP() }

// AnyFakeIP returns the first fake-IP address in the list plus its reason.
func AnyFakeIP(ips []string) (string, string) {
	for _, s := range ips {
		if c := ClassifyString(s); c.IsFakeIP() {
			return s, c.Reason + " [" + c.Vendor + "]"
		}
	}
	return "", ""
}

// SameAddressSet reports whether two address lists contain the same set of
// addresses, ignoring order. Used to detect DNS hijacking by comparing the
// system answer with an authenticated reference answer.
func SameAddressSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, s := range a {
		seen[normaliseIP(s)]++
	}
	for _, s := range b {
		k := normaliseIP(s)
		if seen[k] == 0 {
			return false
		}
		seen[k]--
	}
	return true
}

func normaliseIP(s string) string {
	if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
		return ip.String()
	}
	return strings.TrimSpace(s)
}

// Intersect returns the addresses present in both lists.
func Intersect(a, b []string) []string {
	set := map[string]bool{}
	for _, s := range b {
		set[normaliseIP(s)] = true
	}
	var out []string
	for _, s := range a {
		if set[normaliseIP(s)] {
			out = append(out, s)
		}
	}
	return out
}

// PrefixLen returns the prefix length of a dotted-quad netmask or CIDR string,
// or -1 when it cannot be determined.
func PrefixLen(mask string) int {
	mask = strings.TrimSpace(mask)
	if mask == "" || mask == "default" {
		return -1
	}
	if strings.Contains(mask, "/") {
		if _, n, err := net.ParseCIDR(mask); err == nil {
			ones, _ := n.Mask.Size()
			return ones
		}
		return -1
	}
	ip := net.ParseIP(mask)
	if ip == nil {
		return -1
	}
	if v4 := ip.To4(); v4 != nil {
		ones, _ := net.IPv4Mask(v4[0], v4[1], v4[2], v4[3]).Size()
		return ones
	}
	return -1
}

// IsCatchAllPrefix reports whether a route prefix is so short that it can only
// be a synthetic "send everything to the tunnel" entry. Proxy clients install
// a ladder of /1../8 aggregates instead of a default route so that they do not
// fight with the physical default gateway.
func IsCatchAllPrefix(prefixLen int) bool {
	return prefixLen >= 0 && prefixLen <= 12
}
