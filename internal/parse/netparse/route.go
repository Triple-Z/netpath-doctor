package netparse

import (
	"net"
	"strconv"
	"strings"
)

// reservedBlocks are the address blocks that are never a "send everything to
// the tunnel" route target. A route whose network sits entirely inside one of
// these is ordinary local plumbing (loopback, LAN, multicast, ...).
var reservedBlocks = mustCIDRs(
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"255.255.255.255/32",
)

// ParseBSDNetwork understands the destination syntax used by BSD `netstat -rn`
// and by `ip route`: "default", "1" (classful /8), "128.0/2", "192.168.0"
// (classful /24), "198.18.0.1" (/32).
//
// The classful shorthand is important: BSD prints 1.0.0.0/8 as the bare
// token "1", which is not a valid IP literal, so net.ParseIP would silently
// reject exactly the routes we care about most.
func ParseBSDNetwork(dst string) (*net.IPNet, int, bool) {
	dst = strings.TrimSpace(dst)
	if dst == "" || strings.Contains(dst, ":") {
		return nil, -1, false
	}
	if dst == "default" || dst == "0.0.0.0/0" {
		_, n, _ := net.ParseCIDR("0.0.0.0/0")
		return n, 0, true
	}

	addrPart := dst
	explicit := -1
	if i := strings.Index(dst, "/"); i >= 0 {
		addrPart = dst[:i]
		p, err := strconv.Atoi(dst[i+1:])
		if err != nil || p < 0 || p > 32 {
			return nil, -1, false
		}
		explicit = p
	}

	octets, ok := parseIPv4Octets(addrPart)
	if !ok {
		return nil, -1, false
	}
	prefix := explicit
	if prefix < 0 {
		prefix = len(strings.Split(addrPart, ".")) * 8
	}
	mask := net.CIDRMask(prefix, 32)
	ip := net.IPv4(octets[0], octets[1], octets[2], octets[3])
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}, prefix, true
}

// parseIPv4Octets accepts the classful shorthand used by BSD netstat, where
// "1" means 1.0.0.0 and "128.0" means 128.0.0.0.
func parseIPv4Octets(s string) ([4]byte, bool) {
	var out [4]byte
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return out, false
		}
		out[i] = byte(n)
	}
	return out, true
}

// CoversPublicSpace reports whether a network contains at least one address
// outside every reserved block, i.e. whether routing it through a tunnel would
// capture real internet traffic.
func CoversPublicSpace(n *net.IPNet) bool {
	if n == nil {
		return false
	}
	nOnes, nBits := n.Mask.Size()
	if nBits == 0 {
		return false
	}
	for _, r := range reservedBlocks {
		rOnes, _ := r.Mask.Size()
		if rOnes <= nOnes && r.Contains(n.IP) {
			// The whole network is inside this reserved block.
			return false
		}
	}
	return true
}

// IsTunnelInterface reports whether an interface name looks like a virtual
// tunnel device.
func IsTunnelInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	for _, p := range []string{"utun", "tun", "tap", "ppp", "gif", "stf", "tailscale", "wg", "zt", "ipsec", "vpn"} {
		if strings.HasPrefix(n, p) || strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// IsTunnelHijackRoute reports whether a routing-table row is a "proxy client
// stole the default route" entry: a short prefix that covers public address
// space and whose next hop is a tunnel device or a fake-IP / CGNAT gateway.
func IsTunnelHijackRoute(dst, gateway, iface string) (bool, int) {
	n, prefix, ok := ParseBSDNetwork(dst)
	if !ok {
		return false, -1
	}
	if prefix > 12 {
		return false, prefix
	}
	if !CoversPublicSpace(n) {
		return false, prefix
	}
	if IsTunnelInterface(iface) {
		return true, prefix
	}
	if gateway != "" && !strings.HasPrefix(gateway, "link#") {
		c := ClassifyString(gateway)
		if c.Category == CatFakeIP || c.Category == CatCGNAT {
			return true, prefix
		}
	}
	return false, prefix
}

// PrefixLenOfBSD is a small helper for callers that only need the prefix.
func PrefixLenOfBSD(dst string) int {
	_, p, _ := ParseBSDNetwork(dst)
	return p
}
