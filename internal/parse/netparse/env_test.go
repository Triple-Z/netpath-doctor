package netparse

import (
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestEnvProxyFrom(t *testing.T) {
	tests := []struct {
		name  string
		in    map[string]string
		check func(*testing.T, model.EnvProxy)
	}{
		{
			name: "empty",
			in:   map[string]string{},
			check: func(t *testing.T, e model.EnvProxy) {
				if e.Any() {
					t.Fatal("Any() must be false")
				}
				if len(e.SetKeys) != 0 {
					t.Fatalf("SetKeys = %v", e.SetKeys)
				}
			},
		},
		{
			name: "uppercase wins",
			in:   map[string]string{"HTTP_PROXY": "http://127.0.0.1:7890", "http_proxy": "http://127.0.0.1:1"},
			check: func(t *testing.T, e model.EnvProxy) {
				if e.HTTPProxy != "http://127.0.0.1:7890" {
					t.Fatalf("HTTPProxy = %q", e.HTTPProxy)
				}
				if len(e.SetKeys) != 1 || e.SetKeys[0] != "HTTP_PROXY" {
					t.Fatalf("SetKeys = %v", e.SetKeys)
				}
			},
		},
		{
			name: "lowercase only",
			in:   map[string]string{"all_proxy": "socks5://127.0.0.1:1080"},
			check: func(t *testing.T, e model.EnvProxy) {
				if e.AllProxy != "socks5://127.0.0.1:1080" {
					t.Fatalf("AllProxy = %q", e.AllProxy)
				}
			},
		},
		{
			name: "blank values are ignored",
			in:   map[string]string{"HTTP_PROXY": "   ", "HTTPS_PROXY": "http://127.0.0.1:7897"},
			check: func(t *testing.T, e model.EnvProxy) {
				if e.HTTPProxy != "" {
					t.Fatalf("blank HTTP_PROXY should be ignored, got %q", e.HTTPProxy)
				}
				if e.HTTPSProxy != "http://127.0.0.1:7897" {
					t.Fatalf("HTTPSProxy = %q", e.HTTPSProxy)
				}
			},
		},
		{
			name: "no_proxy only",
			in:   map[string]string{"NO_PROXY": "127.0.0.1,localhost"},
			check: func(t *testing.T, e model.EnvProxy) {
				if e.Any() {
					t.Fatal("NO_PROXY alone must not count as a proxy")
				}
				if e.NoProxy != "127.0.0.1,localhost" {
					t.Fatalf("NoProxy = %q", e.NoProxy)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.check(t, EnvProxyFrom(env(tc.in)))
		})
	}
}

func TestEnvProxyEffective(t *testing.T) {
	e := model.EnvProxy{
		HTTPProxy:  "http://127.0.0.1:7890",
		HTTPSProxy: "http://127.0.0.1:7897",
		AllProxy:   "socks5://127.0.0.1:1080",
	}
	tests := []struct {
		scheme  string
		wantURL string
		wantKey string
	}{
		{"https", "http://127.0.0.1:7897", "HTTPS_PROXY"},
		{"http", "http://127.0.0.1:7890", "HTTP_PROXY"},
		{"tcp", "socks5://127.0.0.1:1080", "ALL_PROXY"},
	}
	for _, tc := range tests {
		gotURL, gotKey := e.Effective(tc.scheme)
		if gotURL != tc.wantURL || gotKey != tc.wantKey {
			t.Errorf("Effective(%q) = (%q,%q), want (%q,%q)", tc.scheme, gotURL, gotKey, tc.wantURL, tc.wantKey)
		}
	}

	onlyAll := model.EnvProxy{AllProxy: "socks5://127.0.0.1:1080"}
	if u, k := onlyAll.Effective("https"); u != "socks5://127.0.0.1:1080" || k != "ALL_PROXY" {
		t.Errorf("ALL_PROXY fallback failed: (%q,%q)", u, k)
	}
	if u, k := (model.EnvProxy{}).Effective("https"); u != "" || k != "" {
		t.Errorf("empty env must yield no proxy: (%q,%q)", u, k)
	}
}

func TestNormalizeProxyURL(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"127.0.0.1:7890", "http://127.0.0.1:7890", false},
		{"http://127.0.0.1:7890", "http://127.0.0.1:7890", false},
		{"socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080", false},
		{"http://", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizeProxyURL(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeProxyURL(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("NormalizeProxyURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestProxyKind(t *testing.T) {
	tests := map[string]string{
		"":                         "",
		"127.0.0.1:7890":           "http",
		"http://127.0.0.1:7890":    "http-connect",
		"https://p:443":            "http-connect",
		"socks5://127.0.0.1:1080":  "socks5",
		"socks5h://127.0.0.1:1080": "socks5",
		"weird://x":                "weird",
	}
	for in, want := range tests {
		if got := ProxyKind(in); got != want {
			t.Errorf("ProxyKind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProxyHostPort(t *testing.T) {
	tests := []struct {
		in       string
		wantHost string
		wantPort int
	}{
		{"", "", 0},
		{"127.0.0.1:7890", "127.0.0.1", 7890},
		{"http://127.0.0.1", "127.0.0.1", 8080},
		{"https://proxy.example", "proxy.example", 443},
		{"socks5://127.0.0.1", "127.0.0.1", 1080},
		{"http://[::1]:7890", "::1", 7890},
		{"http://", "", 0},
	}
	for _, tc := range tests {
		h, p := ProxyHostPort(tc.in)
		if h != tc.wantHost || p != tc.wantPort {
			t.Errorf("ProxyHostPort(%q) = (%q,%d), want (%q,%d)", tc.in, h, p, tc.wantHost, tc.wantPort)
		}
	}
}

func TestNoProxyMatches(t *testing.T) {
	tests := []struct {
		noProxy string
		host    string
		want    bool
	}{
		{"", "example.com", false},
		{"127.0.0.1,localhost,::1", "localhost", true},
		{"127.0.0.1,localhost,::1", "127.0.0.1", true},
		{"127.0.0.1,localhost,::1", "example.com", false},
		{"example.com", "example.com", true},
		{"example.com", "api.example.com", true},
		{"example.com", "notexample.com", false},
		{".example.com", "api.example.com", true},
		{"*", "anything", true},
		{"10.0.0.0/8", "10.1.2.3", true},
		{"10.0.0.0/8", "11.1.2.3", false},
		{"10.0.0.0/8", "example.com", false},
		{"example.com", "", false},
	}
	for _, tc := range tests {
		if got := NoProxyMatches(tc.noProxy, tc.host); got != tc.want {
			t.Errorf("NoProxyMatches(%q,%q) = %v, want %v", tc.noProxy, tc.host, got, tc.want)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for _, h := range []string{"localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]"} {
		if !IsLoopbackHost(h) {
			t.Errorf("%q should be loopback", h)
		}
	}
	for _, h := range []string{"", "example.com", "192.168.0.1", "198.18.0.1"} {
		if IsLoopbackHost(h) {
			t.Errorf("%q should not be loopback", h)
		}
	}
}

func TestCommonProxyPorts(t *testing.T) {
	if len(CommonProxyPorts) == 0 {
		t.Fatal("CommonProxyPorts must not be empty")
	}
	seen := map[int]bool{}
	for _, p := range CommonProxyPorts {
		if p <= 0 || p > 65535 {
			t.Fatalf("invalid port %d", p)
		}
		if seen[p] {
			t.Fatalf("duplicate port %d", p)
		}
		seen[p] = true
	}
}
