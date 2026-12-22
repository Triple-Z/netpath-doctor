package darwinparse

import (
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

// ParseIfconfig parses `ifconfig -a` (or `ifconfig <iface>`).
//
// Real shape:
//
//	utun1024: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
//		inet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc
//		inet6 fe80::5555:6666:7777:8888%utun4 prefixlen 64 scopeid 0x17
//		nd6 options=201<PERFORMNUD,DAD>
//	en0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
//		inet 192.168.1.123 netmask 0xffffff00 broadcast 192.168.1.255
//		media: autoselect
//		status: active
func ParseIfconfig(out string) []model.Interface {
	var ifaces []model.Interface
	var cur *model.Interface

	flush := func() {
		if cur != nil {
			cur.Kind = classifyDarwinInterface(*cur)
			ifaces = append(ifaces, *cur)
			cur = nil
		}
	}

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") &&
			strings.Contains(line, ": flags=") {
			flush()
			name := line[:strings.Index(line, ":")]
			cur = &model.Interface{Name: name, Raw: line}
			cur.Flags = parseIfconfigFlags(line)
			if i := strings.Index(line, "mtu "); i >= 0 {
				rest := line[i+4:]
				if j := strings.IndexAny(rest, " \t"); j >= 0 {
					rest = rest[:j]
				}
				if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil {
					cur.MTU = n
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "inet "):
			cur.IPv4 = append(cur.IPv4, parseInetLine(trimmed))
		case strings.HasPrefix(trimmed, "inet6 "):
			cur.IPv6 = append(cur.IPv6, parseInet6Line(trimmed))
		case strings.HasPrefix(trimmed, "status:"):
			cur.Status = strings.TrimSpace(strings.TrimPrefix(trimmed, "status:"))
		case strings.HasPrefix(trimmed, "media:"):
			cur.Media = strings.TrimSpace(strings.TrimPrefix(trimmed, "media:"))
		}
	}
	flush()
	return ifaces
}

func parseIfconfigFlags(line string) []string {
	i := strings.Index(line, "<")
	j := strings.Index(line, ">")
	if i < 0 || j < 0 || j < i {
		return nil
	}
	var out []string
	for _, p := range strings.Split(line[i+1:j], ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseInetLine turns "inet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc" into
// "198.18.0.1/30".
func parseInetLine(line string) string {
	f := strings.Fields(line)
	if len(f) < 2 {
		return line
	}
	addr := f[1]
	prefix := 32
	for i := 2; i < len(f)-1; i++ {
		if f[i] == "netmask" {
			prefix = hexMaskToPrefix(f[i+1])
		}
	}
	if prefix < 0 {
		prefix = 32
	}
	return addr + "/" + strconv.Itoa(prefix)
}

func parseInet6Line(line string) string {
	f := strings.Fields(line)
	if len(f) < 2 {
		return line
	}
	addr := f[1]
	if i := strings.Index(addr, "%"); i >= 0 {
		addr = addr[:i]
	}
	prefix := 128
	for i := 2; i < len(f)-1; i++ {
		if f[i] == "prefixlen" {
			if n, err := strconv.Atoi(f[i+1]); err == nil {
				prefix = n
			}
		}
	}
	return addr + "/" + strconv.Itoa(prefix)
}

// hexMaskToPrefix converts a BSD hex netmask such as 0xfffffffc to 30.
func hexMaskToPrefix(mask string) int {
	mask = strings.TrimSpace(mask)
	if !strings.HasPrefix(mask, "0x") {
		return -1
	}
	v, err := strconv.ParseUint(mask[2:], 16, 32)
	if err != nil {
		return -1
	}
	bits := 0
	seenZero := false
	for i := 31; i >= 0; i-- {
		if v&(1<<uint(i)) != 0 {
			if seenZero {
				return -1 // non-contiguous mask
			}
			bits++
		} else {
			seenZero = true
		}
	}
	return bits
}

func hasFlag(iface model.Interface, want string) bool {
	for _, f := range iface.Flags {
		if strings.EqualFold(f, want) {
			return true
		}
	}
	return false
}

// classifyDarwinInterface derives the interface kind from its name and
// addresses. It is intentionally heuristic: macOS gives no reliable type field
// for utun devices.
func classifyDarwinInterface(iface model.Interface) string {
	name := iface.Name
	switch {
	case name == "lo0":
		return "loopback"
	case strings.HasPrefix(name, "utun"):
		if hasTailScaleAddr(iface) {
			return "tailscale"
		}
		if hasFakeIPAddr(iface) {
			return "tun-fakeip"
		}
		if hasFlag(iface, "POINTOPOINT") {
			return "tun"
		}
		return "tun"
	case strings.HasPrefix(name, "gif") || strings.HasPrefix(name, "stf"):
		return "tunnel"
	case strings.HasPrefix(name, "bridge"):
		return "bridge"
	case strings.HasPrefix(name, "awdl") || strings.HasPrefix(name, "llw") ||
		strings.HasPrefix(name, "nan") || strings.HasPrefix(name, "ap"):
		return "wireless-adhoc"
	case strings.HasPrefix(name, "en"), strings.HasPrefix(name, "anpi"):
		return "physical"
	default:
		return "other"
	}
}

func hasTailScaleAddr(iface model.Interface) bool {
	for _, a := range iface.IPv4 {
		if netparse.ClassifyString(strings.Split(a, "/")[0]).Category == netparse.CatCGNAT {
			return true
		}
	}
	for _, a := range iface.IPv6 {
		if strings.HasPrefix(strings.ToLower(a), "fd7a:115c:a1e0:") {
			return true
		}
	}
	return false
}

func hasFakeIPAddr(iface model.Interface) bool {
	for _, a := range iface.IPv4 {
		if netparse.IsFakeIPString(strings.Split(a, "/")[0]) {
			return true
		}
	}
	return false
}

// ParseDscacheutilHost parses `dscacheutil -q host -a name <host>`.
//
// Real shape:
//
//	name: github.com
//	ip_address: 198.18.0.152
//	ip_address: 2001:db8::1
func ParseDscacheutilHost(out string) []string {
	var ips []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if !strings.HasPrefix(line, "ip_address:") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, "ip_address:"))
		if v != "" {
			ips = append(ips, v)
		}
	}
	return ips
}

// ParseNetworkServices parses `networksetup -listallnetworkservices`, which
// reveals VPN-ish services that have no visible process (Tailscale,
// Shadowrocket, ...).
func ParseNetworkServices(out string) []string {
	var out2 []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		out2 = append(out2, line)
	}
	return out2
}
