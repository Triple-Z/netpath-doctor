//go:build linux

package platform

import "testing"

const sampleIPRouteTableAll = `default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.10 metric 100
default via 198.18.0.1 dev utun0 table 100
local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1
broadcast 127.255.255.255 dev lo table local proto kernel scope link src 127.0.0.1
local 192.168.1.10 dev eth0 table local proto kernel scope host src 192.168.1.10
unreachable default dev lo table unspec proto kernel metric 4294967295
10.0.0.0/8 dev wg0 table 52
`

func findRoute(entries []RouteTableEntry, dst, iface string) (RouteTableEntry, bool) {
	for _, e := range entries {
		if e.Destination == dst && e.Interface == iface {
			return e, true
		}
	}
	return RouteTableEntry{}, false
}

func TestParseIPRouteTableAllSkipsLocalTableRows(t *testing.T) {
	entries := parseIPRouteTableAll(sampleIPRouteTableAll)

	for _, e := range entries {
		if e.Destination == "local" || e.Destination == "broadcast" {
			t.Fatalf("route type keyword leaked in as a destination: %+v", e)
		}
	}
	if _, ok := findRoute(entries, "127.0.0.1", "lo"); ok {
		t.Fatal("a `table local` row must not become an ordinary route")
	}
	if _, ok := findRoute(entries, "127.255.255.255", "lo"); ok {
		t.Fatal("a broadcast row must not become an ordinary route")
	}
	if _, ok := findRoute(entries, "192.168.1.10", "eth0"); ok {
		t.Fatal("the host's own address in `table local` must not become a route")
	}
	if len(entries) != 4 {
		t.Fatalf("want 4 entries after dropping the local table, got %d: %+v", len(entries), entries)
	}

	phys, ok := findRoute(entries, "default", "eth0")
	if !ok {
		t.Fatalf("the main-table default route must survive: %+v", entries)
	}
	if phys.Gateway != "192.168.1.1" || phys.CatchAll {
		t.Fatalf("physical default route parsed wrong: %+v", phys)
	}

	tun, ok := findRoute(entries, "default", "utun0")
	if !ok {
		t.Fatalf("the tunnel default route must survive: %+v", entries)
	}
	if !tun.CatchAll {
		t.Fatalf("a default route through a tunnel must be a catch-all: %+v", tun)
	}

	// `unreachable default` keeps its destination (the type keyword is only a
	// prefix) and must not be mistaken for a tunnel hijack.
	unreach, ok := findRoute(entries, "default", "lo")
	if !ok {
		t.Fatalf("the unreachable row must keep its destination: %+v", entries)
	}
	if unreach.CatchAll {
		t.Fatalf("an unreachable row must not be reported as a hijack: %+v", unreach)
	}

	wg, ok := findRoute(entries, "10.0.0.0/8", "wg0")
	if !ok {
		t.Fatalf("the overlay route must survive: %+v", entries)
	}
	if wg.CatchAll || wg.PrefixLen != 8 {
		t.Fatalf("a private overlay route must not be a catch-all: %+v", wg)
	}

	var hijack int
	for _, e := range entries {
		if e.CatchAll {
			hijack++
		}
	}
	if hijack != 1 {
		t.Fatalf("exactly one catch-all row expected, got %d: %+v", hijack, entries)
	}
}

func TestParseIPRouteTableAllIgnoresBlankLines(t *testing.T) {
	if got := parseIPRouteTableAll("\n   \n# comment\n"); len(got) != 0 {
		t.Fatalf("blank/comment input must yield no entries, got %+v", got)
	}
}
