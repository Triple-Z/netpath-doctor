package netparse

import (
	"net"
	"testing"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want IPCategory
	}{
		{"clash fake-ip", "198.18.0.152", CatFakeIP},
		{"clash fake-ip upper half", "198.19.255.254", CatFakeIP},
		{"class-e fake-ip", "240.1.2.3", CatFakeIP},
		{"public v4", "8.8.8.8", CatPublic},
		{"public v4 cloudflare", "1.1.1.1", CatPublic},
		{"tailscale cgnat", "100.64.10.20", CatCGNAT},
		{"tailscale magic dns", "100.100.100.100", CatCGNAT},
		{"private 10", "10.1.2.3", CatPrivate},
		{"private 172", "172.20.0.1", CatPrivate},
		{"private 192", "192.168.1.123", CatPrivate},
		{"loopback", "127.0.0.1", CatLoopback},
		{"link local", "169.254.1.1", CatLinkLoc},
		{"multicast", "224.0.0.251", CatReserved},
		{"documentation range", "203.0.113.10", CatReserved},
		{"ipv6 ula", "fd00::1", CatReserved},
		{"ipv6 documentation", "2001:db8::1", CatReserved},
		{"ipv6 public", "2606:4700:4700::1111", CatPublic},
		{"ipv6 link local", "fe80::1", CatLinkLoc},
		{"mihomo ipv6 fake-ip", "fc00::1", CatFakeIP},
		{"mihomo ipv6 fake-ip upper", "fc00:3fff:ffff:ffff:ffff:ffff:ffff:ffff", CatFakeIP},
		{"sing-box ipv6 fake-ip", "fdfe:dcba:9876::1", CatFakeIP},
		{"garbage", "not-an-ip", CatInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyString(tc.ip)
			if got.Category != tc.want {
				t.Fatalf("ClassifyString(%q) = %q (%s), want %q", tc.ip, got.Category, got.Reason, tc.want)
			}
			if got.Reason == "" && tc.want != CatInvalid {
				t.Fatalf("ClassifyString(%q) returned an empty reason", tc.ip)
			}
		})
	}
}

func TestClassifyNil(t *testing.T) {
	if got := Classify(nil); got.Category != CatInvalid {
		t.Fatalf("Classify(nil) = %q, want %q", got.Category, CatInvalid)
	}
}

func TestIsFakeIPString(t *testing.T) {
	if !IsFakeIPString("198.18.0.152") {
		t.Fatal("198.18.0.152 should be fake-ip")
	}
	if IsFakeIPString("8.8.8.8") {
		t.Fatal("8.8.8.8 should not be fake-ip")
	}
	if IsFakeIPString("100.64.10.20") {
		t.Fatal("Tailscale CGNAT must not be treated as fake-ip")
	}
}

func TestAnyFakeIP(t *testing.T) {
	ip, reason := AnyFakeIP([]string{"8.8.8.8", "198.18.0.9", "198.18.0.10"})
	if ip != "198.18.0.9" {
		t.Fatalf("AnyFakeIP returned %q, want 198.18.0.9", ip)
	}
	if reason == "" {
		t.Fatal("AnyFakeIP must explain why")
	}
	if ip, _ := AnyFakeIP([]string{"8.8.8.8"}); ip != "" {
		t.Fatalf("AnyFakeIP returned %q for a clean list", ip)
	}
}

func TestAddFakeIPRange(t *testing.T) {
	if err := AddFakeIPRange("10.99.0.0/16", "test range"); err != nil {
		t.Fatalf("AddFakeIPRange: %v", err)
	}
	if !IsFakeIPString("10.99.1.2") {
		t.Fatal("10.99.1.2 should be fake-ip after AddFakeIPRange")
	}
	if err := AddFakeIPRange("nonsense", ""); err == nil {
		t.Fatal("AddFakeIPRange must reject an invalid CIDR")
	}
	if err := AddFakeIPRange("", ""); err == nil {
		t.Fatal("AddFakeIPRange must reject an empty CIDR")
	}
}

func TestFakeIPRanges(t *testing.T) {
	got := FakeIPRanges()
	if len(got) == 0 {
		t.Fatal("FakeIPRanges must not be empty")
	}
	found := false
	for _, r := range got {
		if r == "198.18.0.0/15" {
			found = true
		}
	}
	if !found {
		t.Fatalf("FakeIPRanges = %v, want it to contain 198.18.0.0/15", got)
	}
}

func TestSameAddressSetAndIntersect(t *testing.T) {
	if !SameAddressSet([]string{"1.1.1.1", "8.8.8.8"}, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Fatal("order must not matter")
	}
	if SameAddressSet([]string{"1.1.1.1"}, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Fatal("different sizes must not match")
	}
	if SameAddressSet([]string{"1.1.1.1"}, []string{"8.8.8.8"}) {
		t.Fatal("different addresses must not match")
	}
	got := Intersect([]string{"198.18.0.1", "8.8.8.8"}, []string{"8.8.8.8"})
	if len(got) != 1 || got[0] != "8.8.8.8" {
		t.Fatalf("Intersect = %v", got)
	}
}

func TestPrefixLen(t *testing.T) {
	tests := map[string]int{
		"255.0.0.0":     8,
		"255.255.255.0": 24,
		"0xfffffffc":    -1, // hex masks are handled by darwinparse
		"default":       -1,
		"198.18.0.0/15": 15,
		"":              -1,
	}
	for in, want := range tests {
		if got := PrefixLen(in); got != want {
			t.Errorf("PrefixLen(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestJoinHostPort(t *testing.T) {
	tests := []struct {
		host string
		port int
		want string
	}{
		{"github.com", 22, "github.com:22"},
		{"1.1.1.1", 443, "1.1.1.1:443"},
		{"2001:db8::1", 443, "[2001:db8::1]:443"},
		{"[2001:db8::1]", 443, "[2001:db8::1]:443"},
		{"", 80, ":80"},
	}
	for _, tc := range tests {
		if got := JoinHostPort(tc.host, tc.port); got != tc.want {
			t.Errorf("JoinHostPort(%q,%d) = %q, want %q", tc.host, tc.port, got, tc.want)
		}
	}
}

func TestParseBSDNetwork(t *testing.T) {
	tests := []struct {
		dst        string
		wantPrefix int
		wantOK     bool
		wantNet    string
	}{
		{"default", 0, true, "0.0.0.0/0"},
		{"1", 8, true, "1.0.0.0/8"},
		{"2/7", 7, true, "2.0.0.0/7"},
		{"16/4", 4, true, "16.0.0.0/4"},
		{"128.0/2", 2, true, "128.0.0.0/2"},
		{"192.168.0", 24, true, "192.168.0.0/24"},
		{"100.64/10", 10, true, "100.64.0.0/10"},
		{"198.18.0.1", 32, true, "198.18.0.1/32"},
		{"garbage", -1, false, ""},
		{"1.2.3.4.5", -1, false, ""},
		{"999", -1, false, ""},
		{"fd7a:115c::1", -1, false, ""},
		{"1/33", -1, false, ""},
	}
	for _, tc := range tests {
		n, prefix, ok := ParseBSDNetwork(tc.dst)
		if ok != tc.wantOK {
			t.Errorf("ParseBSDNetwork(%q) ok=%v, want %v", tc.dst, ok, tc.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if prefix != tc.wantPrefix {
			t.Errorf("ParseBSDNetwork(%q) prefix=%d, want %d", tc.dst, prefix, tc.wantPrefix)
		}
		if n.String() != tc.wantNet {
			t.Errorf("ParseBSDNetwork(%q) net=%s, want %s", tc.dst, n, tc.wantNet)
		}
	}
}

func TestCoversPublicSpace(t *testing.T) {
	tests := []struct {
		dst  string
		want bool
	}{
		{"1", true},
		{"2/7", true},
		{"196.0.0/6", true},
		{"224.0.0/3", true},
		{"127", false},
		{"100.64/10", false},
		{"192.168.0", false},
		{"198.18.0.1", false},
	}
	for _, tc := range tests {
		n, _, ok := ParseBSDNetwork(tc.dst)
		if !ok {
			t.Fatalf("ParseBSDNetwork(%q) failed", tc.dst)
		}
		if got := CoversPublicSpace(n); got != tc.want {
			t.Errorf("CoversPublicSpace(%q) = %v, want %v", tc.dst, got, tc.want)
		}
	}
	if CoversPublicSpace(nil) {
		t.Error("CoversPublicSpace(nil) must be false")
	}
}

func TestIsTunnelInterface(t *testing.T) {
	for _, name := range []string{"utun1024", "utun8", "tun0", "tap0", "tailscale0", "wg0", "ppp0", "zt0"} {
		if !IsTunnelInterface(name) {
			t.Errorf("%q should be a tunnel", name)
		}
	}
	for _, name := range []string{"en0", "lo0", "eth0", "bridge0", ""} {
		if IsTunnelInterface(name) {
			t.Errorf("%q should not be a tunnel", name)
		}
	}
}

// TestIsTunnelHijackRoute pins the behaviour that matters for a typical
// mihomo + Tailscale macOS host.
func TestIsTunnelHijackRoute(t *testing.T) {
	tests := []struct {
		name     string
		dst      string
		gateway  string
		iface    string
		want     bool
		wantPref int
	}{
		{"mihomo /8 ladder", "1", "198.18.0.1", "utun1024", true, 8},
		{"mihomo /7 ladder", "2/7", "198.18.0.1", "utun1024", true, 7},
		{"mihomo /6 ladder", "196.0.0/6", "198.18.0.1", "utun1024", true, 6},
		{"tailscale default", "default", "link#27", "utun8", true, 0},
		{"physical default", "default", "192.168.1.1", "en0", false, 0},
		{"loopback /8", "127", "127.0.0.1", "lo0", false, 8},
		{"cgnat", "100.64/10", "link#27", "utun8", false, 10},
		{"lan", "192.168.1", "link#12", "en0", false, 24},
		{"tunnel host route", "198.18.0.1", "198.18.0.1", "utun1024", false, 32},
		{"fake-ip gateway on a physical nic", "1", "198.18.0.1", "en0", true, 8},
		{"cgnat gateway on a physical nic", "1", "100.64.0.1", "en0", true, 8},
		{"unparsable destination", "bogus", "198.18.0.1", "utun1024", false, -1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, prefix := IsTunnelHijackRoute(tc.dst, tc.gateway, tc.iface)
			if got != tc.want {
				t.Errorf("IsTunnelHijackRoute(%q,%q,%q) = %v, want %v", tc.dst, tc.gateway, tc.iface, got, tc.want)
			}
			if prefix != tc.wantPref {
				t.Errorf("prefix = %d, want %d", prefix, tc.wantPref)
			}
		})
	}
}

func TestPrefixLenOfBSD(t *testing.T) {
	if got := PrefixLenOfBSD("192.176.0/12"); got != 12 {
		t.Fatalf("PrefixLenOfBSD = %d, want 12", got)
	}
	if got := PrefixLenOfBSD("bogus"); got != -1 {
		t.Fatalf("PrefixLenOfBSD = %d, want -1", got)
	}
}

func TestIsCatchAllPrefix(t *testing.T) {
	if !IsCatchAllPrefix(8) || !IsCatchAllPrefix(12) {
		t.Fatal("short prefixes must be catch-all")
	}
	if IsCatchAllPrefix(13) || IsCatchAllPrefix(-1) {
		t.Fatal("long / unknown prefixes must not be catch-all")
	}
}

func TestClassifyIPv4MappedIPv6(t *testing.T) {
	// ::ffff:198.18.0.1 must be classified like 198.18.0.1.
	ip := net.ParseIP("::ffff:198.18.0.1")
	if got := Classify(ip); !got.IsFakeIP() {
		t.Fatalf("IPv4-mapped fake-ip classified as %q", got.Category)
	}
}

func TestBuiltinIPv6FakeIPRanges(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{"mihomo default lower bound", "fc00::", true},
		{"mihomo default upper bound", "fc00:3fff:ffff:ffff:ffff:ffff:ffff:ffff", true},
		{"outside mihomo /18", "fc00:4000::1", false},
		{"outside mihomo /18 high", "fc40::1", false},
		{"sing-box default", "fdfe:dcba:9876::1", true},
		{"sing-box outside /96", "fdfe:dcba:9877::1", false},
		{"plain ULA is not fake-ip", "fd00::1", false},
		{"real public v6", "2606:4700:4700::1111", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsFakeIPString(tc.ip); got != tc.want {
				t.Fatalf("IsFakeIPString(%q) = %v, want %v (%s)", tc.ip, got, tc.want, ClassifyString(tc.ip).Reason)
			}
		})
	}
}

func TestFakeIPRangesIncludeIPv6(t *testing.T) {
	got := FakeIPRanges()
	for _, want := range []string{"fc00::/18", "fdfe:dcba:9876::/96"} {
		found := false
		for _, r := range got {
			if r == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("FakeIPRanges = %v, want it to contain %s", got, want)
		}
	}
}
