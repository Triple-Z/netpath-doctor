package linuxparse

import (
	"testing"
)

func TestParseIPRouteGetText(t *testing.T) {
	out := `1.1.1.1 via 192.168.0.1 dev eth0 src 192.168.0.10 uid 1000
    cache expires 0sec
`
	r := ParseIPRouteGet(out, "1.1.1.1")
	if r.Queried != "1.1.1.1" {
		t.Fatalf("Queried = %q", r.Queried)
	}
	if r.Destination != "1.1.1.1" {
		t.Fatalf("Destination = %q", r.Destination)
	}
	if r.Gateway != "192.168.0.1" {
		t.Fatalf("Gateway = %q", r.Gateway)
	}
	if r.Interface != "eth0" {
		t.Fatalf("Interface = %q", r.Interface)
	}
	if !contains(r.Flags, "src=192.168.0.10") || !contains(r.Flags, "uid=1000") {
		t.Fatalf("Flags = %v", r.Flags)
	}
	if r.Source != "ip route get" {
		t.Fatalf("Source = %q", r.Source)
	}
}

func TestParseIPRouteGetTextTun(t *testing.T) {
	out := `1.0.0.0 via 198.18.0.1 dev tun0 src 198.18.0.1 uid 0
    cache
`
	r := ParseIPRouteGet(out, "1.0.0.0")
	if r.Gateway != "198.18.0.1" || r.Interface != "tun0" {
		t.Fatalf("route wrong: %+v", r)
	}
}

func TestParseIPRouteGetTextOnLink(t *testing.T) {
	out := `broadcast 127.0.0.1 dev lo src 127.0.0.1 uid 0
    cache <local,brd>
`
	r := ParseIPRouteGet(out, "127.0.0.1")
	if r.Gateway != "" {
		t.Fatalf("on-link route must have no gateway, got %q", r.Gateway)
	}
	if r.Interface != "lo" {
		t.Fatalf("Interface = %q", r.Interface)
	}
}

func TestParseIPRouteGetTextMTU(t *testing.T) {
	out := "1.0.0.0 via 192.168.0.1 dev eth0 src 192.168.0.10 mtu 1400 uid 1000\n"
	r := ParseIPRouteGet(out, "1.0.0.0")
	if r.MTU != 1400 {
		t.Fatalf("MTU = %d, want 1400", r.MTU)
	}
}

func TestParseIPRouteGetJSON(t *testing.T) {
	out := `[{"dst":"1.0.0.0","gateway":"192.168.0.1","dev":"eth0","prefsrc":"192.168.0.10","flags":[],"uid":1000,"cache":[]}]`
	r := ParseIPRouteGet(out, "1.0.0.0")
	if r.Gateway != "192.168.0.1" || r.Interface != "eth0" || r.Destination != "1.0.0.0" {
		t.Fatalf("JSON route wrong: %+v", r)
	}
}

func TestParseIPRouteGetJSONCacheMTU(t *testing.T) {
	out := `[{"dst":"1.0.0.0","gateway":"192.168.0.1","dev":"eth0","cache":[{"mtu":1400}]}]`
	r := ParseIPRouteGet(out, "1.0.0.0")
	if r.MTU != 1400 {
		t.Fatalf("MTU = %d, want 1400 (from cache)", r.MTU)
	}
}

func TestParseIPRouteGetJSONStringCache(t *testing.T) {
	out := `[{"type":"local","dst":"127.0.0.1","dev":"lo","prefsrc":"127.0.0.1","flags":[],"uid":1001,"cache":["local"]}]`
	r := ParseIPRouteGet(out, "127.0.0.1")
	if r.Destination != "127.0.0.1" || r.Interface != "lo" {
		t.Fatalf("JSON route with string cache wrong: %+v", r)
	}
	if !contains(r.Flags, "type=local") {
		t.Fatalf("Flags = %v, want type=local", r.Flags)
	}
}

func TestParseIPRouteGetJSONTypeAndTable(t *testing.T) {
	out := `[{"dst":"default","dev":"tun0","type":"unicast","table":"100"}]`
	r := ParseIPRouteGet(out, "1.0.0.0")
	if !contains(r.Flags, "type=unicast") || !contains(r.Flags, "table=100") {
		t.Fatalf("Flags = %v", r.Flags)
	}
}

func TestParseIPRouteGetJSONMalformedFallsBack(t *testing.T) {
	// A JSON-looking but invalid payload must not panic and must fall through
	// to the textual parser.
	out := `[{"dst":`
	r := ParseIPRouteGet(out, "1.0.0.0")
	if r == nil {
		t.Fatal("ParseIPRouteGet returned nil")
	}
	if r.Interface != "" {
		t.Fatalf("expected no interface from malformed input, got %+v", r)
	}
}

func TestParseIPRouteGetEmpty(t *testing.T) {
	r := ParseIPRouteGet("", "1.1.1.1")
	if r == nil || r.Interface != "" || r.Gateway != "" {
		t.Fatalf("empty input = %+v", r)
	}
	if r.Queried != "1.1.1.1" {
		t.Fatalf("Queried = %q", r.Queried)
	}
}

const realIPRule = `0:	from all lookup local
100:	from all fwmark 0x1 lookup 100
32766:	from all lookup main
32767:	from all lookup default
`

func TestParseIPRuleText(t *testing.T) {
	rules := ParseIPRule(realIPRule)
	if len(rules) != 4 {
		t.Fatalf("got %d rules, want 4", len(rules))
	}
	if rules[0].Priority != 0 || rules[0].Table != "local" {
		t.Fatalf("rule 0 wrong: %+v", rules[0])
	}
	if rules[1].Priority != 100 || rules[1].Table != "100" || rules[1].Action != "fwmark 0x1" {
		t.Fatalf("rule 1 wrong: %+v", rules[1])
	}
	if rules[2].Table != "main" || rules[3].Table != "default" {
		t.Fatalf("stock rules wrong: %+v %+v", rules[2], rules[3])
	}
}

func TestParseIPRuleJSON(t *testing.T) {
	out := `[{"priority":0,"from":"all","table":"local"},{"priority":100,"from":"all","fwmark":"0x1","table":"100","action":"blackhole"}]`
	rules := ParseIPRule(out)
	if len(rules) != 2 {
		t.Fatalf("got %d rules, want 2", len(rules))
	}
	if rules[1].Priority != 100 || rules[1].Table != "100" {
		t.Fatalf("rule 1 wrong: %+v", rules[1])
	}
}

func TestParseIPRuleFromTo(t *testing.T) {
	out := "200:\tfrom 192.168.0.0/24 to 10.0.0.0/8 lookup 200\n"
	rules := ParseIPRule(out)
	if len(rules) != 1 {
		t.Fatalf("got %d rules, want 1", len(rules))
	}
	if rules[0].From != "192.168.0.0/24" || rules[0].To != "10.0.0.0/8" || rules[0].Table != "200" {
		t.Fatalf("rule wrong: %+v", rules[0])
	}
}

func TestParseIPRuleJunk(t *testing.T) {
	if got := ParseIPRule("garbage\n\n"); len(got) != 0 {
		t.Fatalf("ParseIPRule = %v", got)
	}
	if got := ParseIPRule(""); len(got) != 0 {
		t.Fatalf("ParseIPRule(\"\") = %v", got)
	}
}

func TestNonDefaultRules(t *testing.T) {
	rules := ParseIPRule(realIPRule)
	got := NonDefaultRules(rules)
	if len(got) != 1 || got[0].Priority != 100 {
		t.Fatalf("NonDefaultRules = %+v, want only the fwmark rule", got)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
