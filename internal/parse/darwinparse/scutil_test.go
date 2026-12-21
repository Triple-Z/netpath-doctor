package darwinparse

import (
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// realScutilDNS follows the shape of real `scutil --dns` output on macOS with a
// Clash Verge fake-IP TUN plus Tailscale; identifying values are fictional.
const realScutilDNS = `DNS configuration

resolver #1
  nameserver[0] : 114.114.114.114
  flags    : Request A records
  reach    : 0x00000002 (Reachable)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

resolver #8
  domain   : tailscale.example.com
  nameserver[0] : 223.5.5.5
  nameserver[1] : 119.29.29.29
  flags    : Request A records
  reach    : 0x00000002 (Reachable)

resolver #10
  domain   : tail00000.ts.net
  nameserver[0] : 100.100.100.100
  flags    : Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 114.114.114.114
  if_index : 12 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)

resolver #2
  nameserver[0] : 114.114.114.114
  if_index : 27 (utun8)
  flags    : Scoped, Request A records, Request AAAA records
  reach    : 0x00000003 (Reachable,Transient Connection)
`

func TestParseScutilDNS(t *testing.T) {
	cfg := ParseScutilDNS(realScutilDNS)
	if cfg == nil {
		t.Fatal("ParseScutilDNS returned nil")
	}
	if len(cfg.Resolvers) != 6 {
		t.Fatalf("got %d resolvers, want 6 (4 global + 2 scoped)", len(cfg.Resolvers))
	}

	var global, scoped []model.Resolver
	for _, r := range cfg.Resolvers {
		if r.Scoped {
			scoped = append(scoped, r)
		} else {
			global = append(global, r)
		}
	}
	if len(global) != 4 || len(scoped) != 2 {
		t.Fatalf("global=%d scoped=%d, want 4 and 2", len(global), len(scoped))
	}

	// resolver #1 (global) must be the default one.
	if global[0].Index != 1 || len(global[0].Nameservers) != 1 || global[0].Nameservers[0] != "114.114.114.114" {
		t.Fatalf("default resolver wrong: %+v", global[0])
	}
	if global[0].Domain != "" {
		t.Fatalf("default resolver must have no domain, got %q", global[0].Domain)
	}
	if global[0].Reach != "0x00000002 (Reachable)" {
		t.Fatalf("reach = %q", global[0].Reach)
	}

	// resolver #2 is the mDNS one.
	if global[1].Domain != "local" || len(global[1].Options) != 1 || global[1].Options[0] != "mdns" {
		t.Fatalf("mdns resolver wrong: %+v", global[1])
	}
	if global[1].Timeout != 5 || global[1].Order != 300000 {
		t.Fatalf("mdns timeout/order wrong: %+v", global[1])
	}

	// resolver #8 has two nameservers and a domain.
	if global[2].Domain != "tailscale.example.com" || len(global[2].Nameservers) != 2 {
		t.Fatalf("tailscale resolver wrong: %+v", global[2])
	}

	// Scoped resolvers carry the if_index / if_name pair.
	if scoped[0].IfIndex != 12 || scoped[0].IfName != "en0" {
		t.Fatalf("scoped resolver #1 wrong: %+v", scoped[0])
	}
	if scoped[1].IfIndex != 27 || scoped[1].IfName != "utun8" {
		t.Fatalf("scoped resolver #2 wrong: %+v", scoped[1])
	}
	if scoped[1].Index != 2 {
		t.Fatalf("scoped resolver index = %d, want 2", scoped[1].Index)
	}
}

func TestParseScutilDNSDefaultNameservers(t *testing.T) {
	cfg := ParseScutilDNS(realScutilDNS)
	got := cfg.DefaultNameservers()
	if len(got) != 1 || got[0] != "114.114.114.114" {
		t.Fatalf("DefaultNameservers = %v, want [114.114.114.114]", got)
	}
}

func TestParseScutilDNSScopedOnlyFallback(t *testing.T) {
	cfg := ParseScutilDNS(`DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 10.0.0.1
  if_index : 5 (en1)
`)
	got := cfg.DefaultNameservers()
	if len(got) != 1 || got[0] != "10.0.0.1" {
		t.Fatalf("scoped-only fallback = %v", got)
	}
}

func TestParseScutilDNSEmpty(t *testing.T) {
	cfg := ParseScutilDNS("")
	if cfg == nil || len(cfg.Resolvers) != 0 {
		t.Fatalf("empty input must yield an empty config, got %+v", cfg)
	}
	if got := cfg.DefaultNameservers(); len(got) != 0 {
		t.Fatalf("DefaultNameservers = %v, want empty", got)
	}
}

func TestDefaultNameserversNilConfig(t *testing.T) {
	var cfg *model.DNSConfig
	if got := cfg.DefaultNameservers(); got != nil {
		t.Fatalf("nil config must return nil, got %v", got)
	}
}

const realScutilProxy = `<dictionary> {
  FTPPassive : 1
  HTTPEnable : 0
  HTTPSEnable : 0
  ProxyAutoConfigEnable : 0
  ProxyAutoDiscoveryEnable : 0
  SOCKSEnable : 0
}
`

func TestParseScutilProxyAllOff(t *testing.T) {
	sp := ParseScutilProxy(realScutilProxy)
	if sp.Any() {
		t.Fatalf("expected no proxy, got %+v", sp)
	}
	if sp.Raw == "" {
		t.Fatal("raw output should be preserved")
	}
}

func TestParseScutilProxyEnabled(t *testing.T) {
	out := `<dictionary> {
  HTTPEnable : 1
  HTTPProxy : 127.0.0.1
  HTTPPort : 7897
  HTTPSEnable : 1
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 7897
  SOCKSEnable : 1
  SOCKSProxy : 127.0.0.1
  SOCKSPort : 7898
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:7897/pac
}
`
	sp := ParseScutilProxy(out)
	if !sp.Any() {
		t.Fatal("Any() must be true")
	}
	if sp.HTTPAddr != "127.0.0.1:7897" {
		t.Fatalf("HTTPAddr = %q", sp.HTTPAddr)
	}
	if sp.HTTPSAddr != "127.0.0.1:7897" {
		t.Fatalf("HTTPSAddr = %q", sp.HTTPSAddr)
	}
	if sp.SOCKSAddr != "127.0.0.1:7898" {
		t.Fatalf("SOCKSAddr = %q", sp.SOCKSAddr)
	}
	if !sp.PACEnabled || sp.PACURL != "http://127.0.0.1:7897/pac" {
		t.Fatalf("PAC wrong: %+v", sp)
	}
}

func TestParseScutilProxyEmpty(t *testing.T) {
	sp := ParseScutilProxy("")
	if sp == nil || sp.Any() {
		t.Fatalf("empty input must yield an empty proxy, got %+v", sp)
	}
}

func TestSplitKV(t *testing.T) {
	tests := []struct {
		in    string
		key   string
		value string
		ok    bool
	}{
		{"  nameserver[0] : 114.114.114.114", "nameserver[0]", "114.114.114.114", true},
		{"  if_index : 12 (en0)", "if_index", "12 (en0)", true},
		{"no colon here", "", "", false},
		{" : value", "", "", false},
	}
	for _, tc := range tests {
		k, v, ok := splitKV(tc.in)
		if ok != tc.ok || k != tc.key || v != tc.value {
			t.Errorf("splitKV(%q) = (%q,%q,%v), want (%q,%q,%v)", tc.in, k, v, ok, tc.key, tc.value, tc.ok)
		}
	}
}
