package darwinparse

import (
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// realIfconfig has the shape of a trimmed `ifconfig -a`; values are fictional.
const realIfconfig = `lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
	options=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>
	inet 127.0.0.1 netmask 0xff000000
	inet6 ::1 prefixlen 128
	inet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
	nd6 options=201<PERFORMNUD,DAD>
gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280
stf0: flags=0<> mtu 1280
en0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	options=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>
	ether 02:00:00:00:00:00
	inet6 fe80::123:4567:89ab:cdef%en0 prefixlen 64 secured scopeid 0xc
	inet 192.168.1.123 netmask 0xffffff00 broadcast 192.168.1.255
	nd6 options=201<PERFORMNUD,DAD>
	media: autoselect
	status: active
utun1024: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
	inet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc
utun8: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
	options=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>
	inet6 fe80::1111:2222:3333:4444%utun8 prefixlen 64 scopeid 0x1b
	inet 100.64.10.20 --> 100.64.10.20 netmask 0xffffffff
	inet6 fd7a:115c:a1e0::abc:1234 prefixlen 48
	nd6 options=201<PERFORMNUD,DAD>
awdl0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether 02:00:00:00:00:00
	inet6 fe80::aaaa:bbff:fecc:dddd%awdl0 prefixlen 64 scopeid 0xd
	media: autoselect
	status: active
`

func byName(t *testing.T, ifaces []model.Interface, name string) model.Interface {
	t.Helper()
	for _, i := range ifaces {
		if i.Name == name {
			return i
		}
	}
	t.Fatalf("interface %q not found in %d parsed interfaces", name, len(ifaces))
	return model.Interface{}
}

func TestParseIfconfig(t *testing.T) {
	ifaces := ParseIfconfig(realIfconfig)
	if len(ifaces) != 7 {
		t.Fatalf("got %d interfaces, want 7", len(ifaces))
	}

	lo := byName(t, ifaces, "lo0")
	if lo.Kind != "loopback" {
		t.Fatalf("lo0 kind = %q", lo.Kind)
	}
	if lo.MTU != 16384 {
		t.Fatalf("lo0 mtu = %d", lo.MTU)
	}
	if len(lo.IPv4) != 1 || lo.IPv4[0] != "127.0.0.1/8" {
		t.Fatalf("lo0 IPv4 = %v", lo.IPv4)
	}
	if len(lo.IPv6) != 2 || lo.IPv6[0] != "::1/128" || lo.IPv6[1] != "fe80::1/64" {
		t.Fatalf("lo0 IPv6 = %v", lo.IPv6)
	}

	en0 := byName(t, ifaces, "en0")
	if en0.Kind != "physical" {
		t.Fatalf("en0 kind = %q", en0.Kind)
	}
	if en0.Status != "active" || en0.Media != "autoselect" {
		t.Fatalf("en0 status/media = %q/%q", en0.Status, en0.Media)
	}
	if len(en0.IPv4) != 1 || en0.IPv4[0] != "192.168.1.123/24" {
		t.Fatalf("en0 IPv4 = %v", en0.IPv4)
	}

	tun := byName(t, ifaces, "utun1024")
	if tun.Kind != "tun-fakeip" {
		t.Fatalf("utun1024 kind = %q, want tun-fakeip", tun.Kind)
	}
	if len(tun.IPv4) != 1 || tun.IPv4[0] != "198.18.0.1/30" {
		t.Fatalf("utun1024 IPv4 = %v", tun.IPv4)
	}

	ts := byName(t, ifaces, "utun8")
	if ts.Kind != "tailscale" {
		t.Fatalf("utun8 kind = %q, want tailscale", ts.Kind)
	}
	if len(ts.IPv4) != 1 || ts.IPv4[0] != "100.64.10.20/32" {
		t.Fatalf("utun8 IPv4 = %v", ts.IPv4)
	}
	if len(ts.IPv6) != 2 {
		t.Fatalf("utun8 IPv6 = %v", ts.IPv6)
	}
	// The %utun8 scope suffix must be stripped.
	for _, a := range ts.IPv6 {
		if len(a) > 0 && a[0] == '%' {
			t.Fatalf("scope suffix leaked: %q", a)
		}
	}

	awdl := byName(t, ifaces, "awdl0")
	if awdl.Kind != "wireless-adhoc" {
		t.Fatalf("awdl0 kind = %q", awdl.Kind)
	}

	gif := byName(t, ifaces, "gif0")
	if gif.Kind != "tunnel" {
		t.Fatalf("gif0 kind = %q", gif.Kind)
	}
	stf := byName(t, ifaces, "stf0")
	if stf.Kind != "tunnel" {
		t.Fatalf("stf0 kind = %q", stf.Kind)
	}
}

func TestParseIfconfigSingle(t *testing.T) {
	out := `utun1024: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
	inet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc
`
	ifaces := ParseIfconfig(out)
	if len(ifaces) != 1 || ifaces[0].Name != "utun1024" {
		t.Fatalf("ParseIfconfig = %+v", ifaces)
	}
}

func TestParseIfconfigEmpty(t *testing.T) {
	if got := ParseIfconfig(""); len(got) != 0 {
		t.Fatalf("ParseIfconfig(\"\") = %v", got)
	}
}

func TestHexMaskToPrefix(t *testing.T) {
	tests := map[string]int{
		"0xff000000":  8,
		"0xffffff00":  24,
		"0xffffffff":  32,
		"0xfffffffc":  30,
		"0xfffffffe":  31,
		"0xff0ff0ff":  -1, // non-contiguous
		"255.255.0.0": -1,
		"0xzz":        -1,
	}
	for in, want := range tests {
		if got := hexMaskToPrefix(in); got != want {
			t.Errorf("hexMaskToPrefix(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestParseIfconfigFlags(t *testing.T) {
	got := parseIfconfigFlags("en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500")
	if len(got) != 3 || got[0] != "UP" || got[2] != "RUNNING" {
		t.Fatalf("parseIfconfigFlags = %v", got)
	}
	if got := parseIfconfigFlags("no flags here"); got != nil {
		t.Fatalf("parseIfconfigFlags = %v, want nil", got)
	}
}

func TestParseDscacheutilHost(t *testing.T) {
	out := `name: github.com
ip_address: 198.18.0.152
ip_address: 2001:db8::1
`
	ips := ParseDscacheutilHost(out)
	if len(ips) != 2 || ips[0] != "198.18.0.152" || ips[1] != "2001:db8::1" {
		t.Fatalf("ParseDscacheutilHost = %v", ips)
	}
	if got := ParseDscacheutilHost("name: x\n"); len(got) != 0 {
		t.Fatalf("no addresses expected, got %v", got)
	}
}

func TestParseNetworkServices(t *testing.T) {
	out := `An asterisk (*) denotes that a network service is disabled.
Thunderbolt Bridge
Wi-Fi
Tailscale
Shadowrocket
`
	got := ParseNetworkServices(out)
	if len(got) != 4 || got[2] != "Tailscale" || got[3] != "Shadowrocket" {
		t.Fatalf("ParseNetworkServices = %v", got)
	}
	if got := ParseNetworkServices(""); len(got) != 0 {
		t.Fatalf("ParseNetworkServices(\"\") = %v", got)
	}
}
