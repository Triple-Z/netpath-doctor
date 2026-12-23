package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		name       string
		raw        string
		portFlag   int
		pathFlag   string
		wantHost   string
		wantPort   int
		wantScheme string
		wantPath   string
		wantIsIP   bool
		wantErr    bool
	}{
		{name: "bare host defaults to 443", raw: "api.anthropic.com", pathFlag: "/", wantHost: "api.anthropic.com", wantPort: 443, wantScheme: "https", wantPath: "/"},
		{name: "host:port", raw: "github.com:22", pathFlag: "/", wantHost: "github.com", wantPort: 22, wantScheme: "tcp", wantPath: "/"},
		{name: "port flag", raw: "github.com", portFlag: 22, pathFlag: "/", wantHost: "github.com", wantPort: 22, wantScheme: "tcp", wantPath: "/"},
		{name: "https url", raw: "https://api.openai.com/v1/models", pathFlag: "/", wantHost: "api.openai.com", wantPort: 443, wantScheme: "https", wantPath: "/v1/models"},
		{name: "http url", raw: "http://example.com", pathFlag: "/", wantHost: "example.com", wantPort: 80, wantScheme: "http", wantPath: "/"},
		{name: "url with port", raw: "https://example.com:8443/x", pathFlag: "/", wantHost: "example.com", wantPort: 8443, wantScheme: "https", wantPath: "/x"},
		{name: "ws url", raw: "wss://example.com/socket", pathFlag: "/", wantHost: "example.com", wantPort: 443, wantScheme: "wss", wantPath: "/socket"},
		{name: "ip literal", raw: "198.18.0.152", pathFlag: "/", wantHost: "198.18.0.152", wantPort: 443, wantScheme: "https", wantPath: "/", wantIsIP: true},
		{name: "ip with port", raw: "198.18.0.152:22", pathFlag: "/", wantHost: "198.18.0.152", wantPort: 22, wantScheme: "tcp", wantPath: "/", wantIsIP: true},
		{name: "ipv6 literal", raw: "[2001:db8::1]:443", pathFlag: "/", wantHost: "2001:db8::1", wantPort: 443, wantScheme: "https", wantPath: "/", wantIsIP: true},
		{name: "port flag overrides scheme default", raw: "http://example.com", portFlag: 8080, pathFlag: "/", wantHost: "example.com", wantPort: 8080, wantScheme: "http", wantPath: "/"},
		{name: "explicit url port wins over flag", raw: "https://example.com:8443/x", portFlag: 8080, pathFlag: "/", wantHost: "example.com", wantPort: 8443, wantScheme: "https", wantPath: "/x"},
		{name: "empty", raw: "  ", wantErr: true},
		{name: "bad url", raw: "http://[::1", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTarget(i18n.LangEN, tc.raw, tc.portFlag, tc.pathFlag)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParseTarget(%q) err = %v, wantErr = %v", tc.raw, err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if got.Host != tc.wantHost {
				t.Errorf("Host = %q, want %q", got.Host, tc.wantHost)
			}
			if got.Port != tc.wantPort {
				t.Errorf("Port = %d, want %d", got.Port, tc.wantPort)
			}
			if got.Scheme != tc.wantScheme {
				t.Errorf("Scheme = %q, want %q", got.Scheme, tc.wantScheme)
			}
			if got.Path != tc.wantPath {
				t.Errorf("Path = %q, want %q", got.Path, tc.wantPath)
			}
			if got.IsIP != tc.wantIsIP {
				t.Errorf("IsIP = %v, want %v", got.IsIP, tc.wantIsIP)
			}
		})
	}
}

func TestBaseURL(t *testing.T) {
	if got := baseURL(mustTarget(t, "https://api.anthropic.com/v1/messages")); got != "https://api.anthropic.com:443/v1/messages" {
		t.Fatalf("baseURL = %q", got)
	}
	if got := baseURL(mustTarget(t, "github.com:22")); got != "http://github.com:22/" {
		t.Fatalf("baseURL = %q", got)
	}
	if got := baseURL(mustTarget(t, "github.com")); got != "https://github.com:443/" {
		t.Fatalf("baseURL = %q", got)
	}
}

func mustTarget(t *testing.T, raw string) model.Target {
	t.Helper()
	tg, err := ParseTarget(i18n.LangEN, raw, 0, "/")
	if err != nil {
		t.Fatalf("ParseTarget(%q): %v", raw, err)
	}
	return tg
}

func TestSchemeForProbe(t *testing.T) {
	if got := schemeForProbe(mustTarget(t, "github.com")); got != "https" {
		t.Fatalf("schemeForProbe = %q", got)
	}
	if got := schemeForProbe(mustTarget(t, "github.com:22")); got != "tcp" {
		t.Fatalf("schemeForProbe = %q", got)
	}
	if got := schemeForProbe(mustTarget(t, "github.com:80")); got != "http" {
		t.Fatalf("schemeForProbe = %q", got)
	}
	if got := schemeForProbe(mustTarget(t, "http://example.com")); got != "http" {
		t.Fatalf("schemeForProbe = %q", got)
	}
}

func TestWantTLSAndHTTP(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		opts      Options
		wantTLS   bool
		wantHTTP  bool
		wantProbe string
	}{
		{
			name:    "plain http url runs http without tls",
			raw:     "http://www.google.com",
			wantTLS: false, wantHTTP: true, wantProbe: "http://www.google.com/",
		},
		{
			name:    "plain http url on custom port",
			raw:     "http://localhost:3000/health",
			wantTLS: false, wantHTTP: true, wantProbe: "http://localhost:3000/health",
		},
		{
			name:    "http scheme on 443 stays plaintext unless forced",
			raw:     "http://example.com:443",
			wantTLS: false, wantHTTP: true, wantProbe: "http://example.com:443/",
		},
		{
			name:    "bare host:80 runs plain http",
			raw:     "www.google.com:80",
			wantTLS: false, wantHTTP: true, wantProbe: "http://www.google.com/",
		},
		{
			name:    "bare host:8080 runs plain http",
			raw:     "example.com:8080",
			wantTLS: false, wantHTTP: true, wantProbe: "http://example.com:8080/",
		},
		{
			name:    "https url runs tls and http",
			raw:     "https://api.openai.com/v1/models",
			wantTLS: true, wantHTTP: true, wantProbe: "https://api.openai.com/v1/models",
		},
		{
			name:    "ssh port skips both tls and http",
			raw:     "github.com:22",
			wantTLS: false, wantHTTP: false, wantProbe: "http://github.com:22/",
		},
		{
			name:    "imaps port runs tls without http",
			raw:     "imap.gmail.com:993",
			wantTLS: true, wantHTTP: false, wantProbe: "https://imap.gmail.com:993/",
		},
		{
			name:    "force tls on custom port",
			raw:     "example.com:8080",
			opts:    Options{ForceTLS: true},
			wantTLS: true, wantHTTP: true, wantProbe: "https://example.com:8080/",
		},
		{
			name:    "no-http disables http on plain http url",
			raw:     "http://www.google.com",
			opts:    Options{NoHTTP: true},
			wantTLS: false, wantHTTP: false, wantProbe: "http://www.google.com/",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tg := mustTarget(t, tc.raw)
			gotTLS := wantTLS(tg, &tc.opts)
			if gotTLS != tc.wantTLS {
				t.Fatalf("wantTLS(%q) = %v, want %v", tc.raw, gotTLS, tc.wantTLS)
			}
			gotHTTP := wantHTTP(tg, gotTLS, &tc.opts)
			if gotHTTP != tc.wantHTTP {
				t.Fatalf("wantHTTP(%q) = %v, want %v", tc.raw, gotHTTP, tc.wantHTTP)
			}
			if gotURL := probeBaseURL(tg, gotTLS); gotURL != tc.wantProbe {
				t.Fatalf("probeBaseURL(%q) = %q, want %q", tc.raw, gotURL, tc.wantProbe)
			}
		})
	}
}

func TestParseFlagsVersion(t *testing.T) {
	var out, errb bytes.Buffer
	code := Run([]string{"--version"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "netpath-doctor") {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestParseFlagsRequiresTarget(t *testing.T) {
	t.Setenv(i18n.EnvLang, string(i18n.LangZH))
	var out, errb bytes.Buffer
	code := Run(nil, &out, &errb)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "需要一个目标") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestParseFlagsRequiresTargetEnglish(t *testing.T) {
	t.Setenv(i18n.EnvLang, string(i18n.LangEN))
	var out, errb bytes.Buffer
	if code := Run(nil, &out, &errb); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "a target is required") {
		t.Fatalf("stderr = %q", errb.String())
	}
	if cjkRe.MatchString(errb.String()) {
		t.Fatalf("the English usage must not contain CJK:\n%s", errb.String())
	}
}

// TestLangFlagBeatsEnvironment pins the documented precedence: an explicit
// --lang wins over NETPATH_LANG, and the pre-scan happens before the flag set
// is built so even --help speaks the requested language.
func TestLangFlagBeatsEnvironment(t *testing.T) {
	t.Setenv(i18n.EnvLang, string(i18n.LangZH))
	for _, args := range [][]string{
		{"--lang", "en", "--help"},
		{"--lang=en", "--help"},
		{"-lang", "en", "--help"},
		{"-lang=en", "--help"},
	} {
		var out, errb bytes.Buffer
		if code := Run(args, &out, &errb); code != 0 {
			t.Fatalf("%v: exit code = %d, stderr = %s", args, code, errb.String())
		}
		if cjkRe.MatchString(errb.String()) {
			t.Fatalf("%v: --lang en must win over NETPATH_LANG=zh:\n%s", args, errb.String())
		}
		if !strings.Contains(errb.String(), "Usage:") {
			t.Fatalf("%v: stderr = %s", args, errb.String())
		}
	}

	var out, errb bytes.Buffer
	if code := Run([]string{"--lang", "zh", "--help"}, &out, &errb); code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "用法:") {
		t.Fatalf("stderr = %s", errb.String())
	}
}

func TestLangFlagRejectsUnknownValue(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Run([]string{"--lang", "fr", "example.com"}, &out, &errb); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "fr") || !strings.Contains(errb.String(), "en, zh") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestParseFlagsRejectsUnknownFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Run([]string{"--nope", "example.com"}, &out, &errb); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}

func TestParseFlagsAcceptsTargetAndFlags(t *testing.T) {
	opts, err := parseFlags([]string{
		"--json", "--no-color", "--timeout", "3s", "--ws", "--sse",
		"--ws-path", "/socket", "--sse-path", "/events", "--port", "8443",
		"--fakeip-range", "10.99.0.0/16", "--max-ips", "1", "example.com",
	}, &bytes.Buffer{}, i18n.LangEN)
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if !opts.JSON || !opts.NoColor || !opts.WS || !opts.SSE {
		t.Fatalf("boolean flags wrong: %+v", opts)
	}
	if opts.Timeout != 3*time.Second {
		t.Fatalf("Timeout = %v", opts.Timeout)
	}
	if opts.WSPath != "/socket" || opts.SSEPath != "/events" {
		t.Fatalf("paths = %q/%q", opts.WSPath, opts.SSEPath)
	}
	if opts.Port != 8443 || opts.MaxIPs != 1 {
		t.Fatalf("port/max-ips = %d/%d", opts.Port, opts.MaxIPs)
	}
	if opts.Target != "example.com" {
		t.Fatalf("Target = %q", opts.Target)
	}
	if opts.FakeIPRange != "10.99.0.0/16" {
		t.Fatalf("FakeIPRange = %q", opts.FakeIPRange)
	}
}

func TestParseFlagsPIDMode(t *testing.T) {
	opts, err := parseFlags([]string{"--pid", "1234"}, &bytes.Buffer{}, i18n.LangEN)
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if opts.PID != 1234 || opts.Proc != "" {
		t.Fatalf("opts = %+v", opts)
	}
}

func TestParseFlagsProcMode(t *testing.T) {
	opts, err := parseFlags([]string{"--proc", "opencode"}, &bytes.Buffer{}, i18n.LangEN)
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if opts.Proc != "opencode" || opts.PID != 0 {
		t.Fatalf("opts = %+v", opts)
	}
}

func TestDoHEndpointFromURL(t *testing.T) {
	ep, err := dohEndpointFromURL(i18n.LangEN, "https://1.1.1.1/dns-query")
	if err != nil {
		t.Fatalf("dohEndpointFromURL: %v", err)
	}
	if ep.DialIP != "1.1.1.1" {
		t.Fatalf("DialIP = %q", ep.DialIP)
	}
	if _, err := dohEndpointFromURL(i18n.LangEN, "http://1.1.1.1/dns-query"); err == nil {
		t.Fatal("a plain-http DoH endpoint must be rejected")
	}
	if _, err := dohEndpointFromURL(i18n.LangEN, "://bad"); err == nil {
		t.Fatal("a malformed URL must be rejected")
	}
}

// cjkRe matches a Han ideograph; an English report must never contain one.
var cjkRe = regexp.MustCompile("[\u4e00-\u9fff]")

func TestIsTTYOnBuffer(t *testing.T) {
	if isTTY(&bytes.Buffer{}) {
		t.Fatal("a bytes.Buffer is not a TTY")
	}
}
