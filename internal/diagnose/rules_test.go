package diagnose

import (
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

func codes(fs []model.Finding) map[string]model.Finding {
	out := map[string]model.Finding{}
	for _, f := range fs {
		out[f.Code] = f
	}
	return out
}

func severityOf(fs []model.Finding, code string) model.Severity {
	for _, f := range fs {
		if f.Code == code {
			return f.Severity
		}
	}
	return ""
}

// baseReport pins Lang to "zh" so the pre-existing Chinese assertions keep
// their coverage; the English path is covered by TestAnalyzeEnglishHasNoCJK
// and by internal/i18n's own TestEnglishOutputHasZeroCJK.
func baseReport() *model.Report {
	return &model.Report{
		Tool:     "netpath-doctor",
		Version:  "0.1.0",
		Mode:     "target",
		Platform: "darwin/arm64",
		Lang:     string(i18n.LangZH),
		Target:   model.Target{Host: "example.com", Port: 443, Scheme: "https"},
	}
}

// ------------------------------------------------------------------ env rules

func TestEnvRulesNoProxy(t *testing.T) {
	r := baseReport()
	fs := envRules(r, Input{Report: r})
	if _, ok := codes(fs)["ENV_PROXY_NONE"]; !ok {
		t.Fatalf("expected ENV_PROXY_NONE, got %v", fs)
	}
}

func TestEnvRulesProxySet(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{
		HTTPProxy: "http://127.0.0.1:7890",
		SetKeys:   []string{"HTTP_PROXY"},
		NoProxy:   "127.0.0.1,localhost,::1",
	}
	fs := envRules(r, Input{Report: r})
	if _, ok := codes(fs)["ENV_PROXY_SET"]; !ok {
		t.Fatalf("expected ENV_PROXY_SET, got %v", fs)
	}
	if _, ok := codes(fs)["ENV_PROXY_NO_LOCALHOST_BYPASS"]; ok {
		t.Fatal("NO_PROXY already covers localhost, no warning expected")
	}
}

func TestEnvRulesDeadProxyPort(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{HTTPProxy: "http://127.0.0.1:7890", SetKeys: []string{"HTTP_PROXY"}}
	// No listeners at all -> the proxy port must be reported as dead.
	fs := envRules(r, Input{Report: r})
	f, ok := codes(fs)["ENV_PROXY_DEAD"]
	if !ok {
		t.Fatalf("expected ENV_PROXY_DEAD, got %v", fs)
	}
	if f.Severity != model.SevCritical {
		t.Fatalf("severity = %q", f.Severity)
	}
}

func TestEnvRulesLiveProxyPort(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{HTTPProxy: "http://127.0.0.1:7890", SetKeys: []string{"HTTP_PROXY"}}
	r.Listeners = []model.Listener{{Command: "mihomo", PID: 1, Addr: "127.0.0.1", Port: 7890}}
	fs := envRules(r, Input{Report: r})
	if _, ok := codes(fs)["ENV_PROXY_DEAD"]; ok {
		t.Fatal("a listening proxy port must not be reported as dead")
	}
}

func TestEnvRulesWildcardListenerCounts(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{AllProxy: "socks5://127.0.0.1:1080", SetKeys: []string{"ALL_PROXY"}}
	r.Listeners = []model.Listener{{Command: "x", PID: 1, Addr: "*", Port: 1080}}
	if _, ok := codes(envRules(r, Input{Report: r}))["ENV_PROXY_DEAD"]; ok {
		t.Fatal("a wildcard listener must satisfy the proxy port")
	}
}

func TestEnvRulesFakeIPProxyHost(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{HTTPProxy: "http://198.18.0.5:7890", SetKeys: []string{"HTTP_PROXY"}}
	f, ok := codes(envRules(r, Input{Report: r}))["ENV_PROXY_FAKEIP"]
	if !ok {
		t.Fatal("expected ENV_PROXY_FAKEIP")
	}
	if f.Severity != model.SevCritical {
		t.Fatalf("severity = %q", f.Severity)
	}
}

func TestEnvRulesNoProxyMissingLocalhost(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{HTTPProxy: "http://127.0.0.1:7890", SetKeys: []string{"HTTP_PROXY"}, NoProxy: "example.com"}
	if _, ok := codes(envRules(r, Input{Report: r}))["ENV_PROXY_NO_LOCALHOST_BYPASS"]; !ok {
		t.Fatal("expected ENV_PROXY_NO_LOCALHOST_BYPASS")
	}
}

func TestEnvRulesSystemAndEnvProxy(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{HTTPProxy: "http://127.0.0.1:7890", SetKeys: []string{"HTTP_PROXY"}, NoProxy: "localhost"}
	r.SysProxy = &model.SystemProxy{HTTPEnabled: true, HTTPAddr: "127.0.0.1:8080"}
	if _, ok := codes(envRules(r, Input{Report: r}))["ENV_AND_SYSTEM_PROXY"]; !ok {
		t.Fatal("expected ENV_AND_SYSTEM_PROXY")
	}
}

// ----------------------------------------------------------------- dns rules

func TestDNSRulesFakeIPWhenL7Failed(t *testing.T) {
	r := baseReport()
	r.DNS = model.DNSResult{
		Host:         "example.com",
		SystemIPs:    []string{"198.18.0.152"},
		ReferenceIPs: []string{"1.2.3.4"},
		ReferenceVia: "doh:cloudflare-dns.com",
		FakeIP:       true,
		FakeIPReason: "198.18.0.0/15",
		Hijacked:     true,
		HijackReason: "system returned a fake-ip",
	}
	r.Probes.Banner = model.BannerResult{Attempted: true, Err: "i/o timeout"}
	fs := dnsRules(r)
	if severityOf(fs, "DNS_FAKEIP") != model.SevCritical {
		t.Fatalf("DNS_FAKEIP severity = %q, want critical when L7 failed", severityOf(fs, "DNS_FAKEIP"))
	}
	if severityOf(fs, "DNS_HIJACKED") != model.SevCritical {
		t.Fatal("DNS_HIJACKED must be critical when L7 failed")
	}
}

func TestDNSRulesFakeIPWhenL7Unprobed(t *testing.T) {
	r := baseReport()
	r.Target = model.Target{Host: "www.google.com", Port: 80, Scheme: "http"}
	r.DNS = model.DNSResult{
		Host:         "www.google.com",
		SystemIPs:    []string{"198.18.0.114"},
		ReferenceIPs: []string{"142.251.157.119"},
		ReferenceVia: "doh:cloudflare-dns.com",
		FakeIP:       true,
		FakeIPReason: "198.18.0.0/15",
		Hijacked:     true,
		HijackReason: "system returned a fake-ip",
	}
	r.Probes.TCP = []model.TCPResult{{Mode: "direct", OK: true, RemoteIP: "198.18.0.114", LocalAgent: true}}
	fs := dnsRules(r)
	if severityOf(fs, "DNS_FAKEIP") != model.SevWarn {
		t.Fatalf("DNS_FAKEIP severity = %q, want warn when L7 was not probed", severityOf(fs, "DNS_FAKEIP"))
	}
	if severityOf(fs, "DNS_HIJACKED") != model.SevWarn {
		t.Fatalf("DNS_HIJACKED severity = %q, want warn when L7 was not probed", severityOf(fs, "DNS_HIJACKED"))
	}
	f := codes(fs)["DNS_FAKEIP"]
	if !strings.Contains(f.Detail, "未执行应用层探测") {
		t.Fatalf("detail should note L7 was not probed: %q", f.Detail)
	}
	if strings.Contains(f.Action, "应用层没有响应") {
		t.Fatalf("action must not falsely claim L7 had no response: %q", f.Action)
	}
}

func TestDNSRulesFakeIPWithoutHijack(t *testing.T) {
	r := baseReport()
	r.DNS = model.DNSResult{
		Host:         "example.com",
		SystemIPs:    []string{"198.18.0.152"},
		ReferenceIPs: []string{"198.18.0.152"},
		FakeIP:       true,
		FakeIPReason: "198.18.0.0/15",
	}
	fs := dnsRules(r)
	if severityOf(fs, "DNS_FAKEIP") != model.SevWarn {
		t.Fatalf("DNS_FAKEIP severity = %q, want warn", severityOf(fs, "DNS_FAKEIP"))
	}
	if _, ok := codes(fs)["DNS_HIJACKED"]; ok {
		t.Fatal("no hijack verdict expected")
	}
}

func TestDNSRulesSkipped(t *testing.T) {
	r := baseReport()
	r.DNS = model.DNSResult{Skipped: true, SkippedReason: "ip literal"}
	fs := dnsRules(r)
	if len(fs) != 1 || fs[0].Code != "DNS_SKIPPED" {
		t.Fatalf("dnsRules = %v", fs)
	}
}

func TestDNSRulesNoReference(t *testing.T) {
	r := baseReport()
	r.DNS = model.DNSResult{Host: "example.com", SystemIPs: []string{"1.2.3.4"}}
	if _, ok := codes(dnsRules(r))["DNS_NO_REFERENCE"]; !ok {
		t.Fatal("expected DNS_NO_REFERENCE")
	}
}

func TestDNSRulesUDPIntercepted(t *testing.T) {
	r := baseReport()
	r.DNS = model.DNSResult{
		Host:      "example.com",
		SystemIPs: []string{"1.2.3.4"},
		Sources: []model.DNSSource{
			{Name: "udp:1.2.3.4", Kind: "udp", IPs: []string{"198.18.0.9"}},
			{Name: "udp:93.184.216.34", Kind: "udp", IPs: []string{"198.18.0.10"}},
		},
	}
	if _, ok := codes(dnsRules(r))["DNS_UDP_INTERCEPTED"]; !ok {
		t.Fatal("expected DNS_UDP_INTERCEPTED")
	}
}

// --------------------------------------------------------------- route rules

func TestRouteRulesCatchAll(t *testing.T) {
	r := baseReport()
	r.Routes = []model.Route{{Queried: "1.2.3.4", Destination: "1.0.0.0", Mask: "255.0.0.0", Gateway: "198.18.0.1", Interface: "utun1024"}}
	in := Input{
		Report: r,
		RouteTable: []RouteTableRow{
			{Destination: "1", Gateway: "198.18.0.1", Interface: "utun1024", PrefixLen: 8, CatchAll: true},
			{Destination: "2/7", Gateway: "198.18.0.1", Interface: "utun1024", PrefixLen: 7, CatchAll: true},
			{Destination: "127", Gateway: "127.0.0.1", Interface: "lo0", PrefixLen: 8},
		},
	}
	f, ok := codes(routeRules(r, in))["ROUTE_CATCHALL_TUN"]
	if !ok {
		t.Fatal("expected ROUTE_CATCHALL_TUN")
	}
	if !strings.Contains(f.Detail, "utun1024") {
		t.Fatalf("detail = %q", f.Detail)
	}
	if strings.Contains(f.Detail, "lo0") {
		t.Fatalf("lo0 must not be listed: %q", f.Detail)
	}
	if !strings.Contains(f.Detail, "/8") {
		t.Fatalf("detail should mention the shortest prefix: %q", f.Detail)
	}
}

func TestRouteRulesGatewayFakeIP(t *testing.T) {
	r := baseReport()
	r.Routes = []model.Route{{Queried: "1.2.3.4", Gateway: "198.18.0.1", Interface: "utun1024"}}
	if _, ok := codes(routeRules(r, Input{Report: r}))["ROUTE_GATEWAY_FAKEIP"]; !ok {
		t.Fatal("expected ROUTE_GATEWAY_FAKEIP")
	}
}

func TestRouteRulesQueryFailed(t *testing.T) {
	r := baseReport()
	r.Routes = []model.Route{{Queried: "1.2.3.4", Err: "route: not found"}}
	fs := routeRules(r, Input{Report: r})
	if len(fs) != 1 || fs[0].Code != "ROUTE_QUERY_FAILED" {
		t.Fatalf("routeRules = %v", fs)
	}
}

func TestRouteRulesNoRoutes(t *testing.T) {
	r := baseReport()
	if got := routeRules(r, Input{Report: r}); got != nil {
		t.Fatalf("routeRules = %v, want nil", got)
	}
}

// ---------------------------------------------------------------- port rules

func TestPortRulesNonHTTPOnFakeIPTun(t *testing.T) {
	r := baseReport()
	r.Target.Port = 22
	r.DNS = model.DNSResult{FakeIP: true, SystemIPs: []string{"198.18.0.152"}}
	r.Routes = []model.Route{{Queried: "198.18.0.152", Interface: "utun1024"}}
	f, ok := codes(portRules(r))["PORT_NONHTTP_ON_TUN"]
	if !ok {
		t.Fatal("expected PORT_NONHTTP_ON_TUN")
	}
	if !strings.Contains(f.Action, "--port 443") {
		t.Fatalf("action should suggest the 443 comparison: %q", f.Action)
	}
}

func TestPortRulesSkippedForHTTPPorts(t *testing.T) {
	for _, port := range []int{80, 443, 8080, 8443} {
		r := baseReport()
		r.Target.Port = port
		r.DNS = model.DNSResult{FakeIP: true, SystemIPs: []string{"198.18.0.152"}}
		r.Routes = []model.Route{{Queried: "198.18.0.152", Interface: "utun1024"}}
		if got := portRules(r); got != nil {
			t.Fatalf("port %d must not warn: %v", port, got)
		}
	}
}

func TestPortRulesSkippedWithoutFakeIP(t *testing.T) {
	r := baseReport()
	r.Target.Port = 22
	r.Routes = []model.Route{{Queried: "1.2.3.4", Interface: "utun1024"}}
	if got := portRules(r); got != nil {
		t.Fatalf("no fake-ip means no warning, got %v", got)
	}
}

func TestPortRulesSkippedOnPhysicalInterface(t *testing.T) {
	r := baseReport()
	r.Target.Port = 22
	r.DNS = model.DNSResult{FakeIP: true, SystemIPs: []string{"198.18.0.152"}}
	r.Routes = []model.Route{{Queried: "198.18.0.152", Interface: "en0"}}
	if got := portRules(r); got != nil {
		t.Fatalf("a physical egress must not warn, got %v", got)
	}
}

// ----------------------------------------------------------------- tcp rules

func TestTCPRulesOK(t *testing.T) {
	r := baseReport()
	r.Probes.TCP = []model.TCPResult{{Mode: "direct", OK: true, DurationMs: 12, RemoteIP: "1.2.3.4"}}
	if got := tcpRules(r, Input{Report: r}); len(got) != 0 {
		t.Fatalf("a clean direct handshake must produce no finding, got %v", got)
	}
}

func TestTCPRulesAnsweredLocally(t *testing.T) {
	r := baseReport()
	r.Probes.TCP = []model.TCPResult{{Mode: "direct", OK: true, DurationMs: 0.3, RemoteIP: "198.18.0.152", LocalAgent: true}}
	f, ok := codes(tcpRules(r, Input{Report: r}))["TCP_ANSWERED_LOCALLY"]
	if !ok {
		t.Fatal("expected TCP_ANSWERED_LOCALLY")
	}
	if f.Severity != model.SevWarn {
		t.Fatalf("severity = %q", f.Severity)
	}
}

func TestTCPRulesFailure(t *testing.T) {
	r := baseReport()
	r.Probes.TCP = []model.TCPResult{{Mode: "direct", OK: false, Err: "connection refused"}}
	if severityOf(tcpRules(r, Input{Report: r}), "TCP_FAIL") != model.SevCritical {
		t.Fatal("TCP_FAIL must be critical")
	}
}

func TestTCPRulesViaEnvProxy(t *testing.T) {
	r := baseReport()
	r.Probes.TCP = []model.TCPResult{{Mode: "proxy", OK: true, ViaProxy: "http://127.0.0.1:7890", ProxyKind: "http-connect"}}
	if _, ok := codes(tcpRules(r, Input{Report: r}))["TCP_VIA_ENV_PROXY"]; !ok {
		t.Fatal("expected TCP_VIA_ENV_PROXY")
	}
}

// -------------------------------------------------------------- banner rules

func TestBannerRulesSwallowed(t *testing.T) {
	r := baseReport()
	r.Target.Port = 22
	r.Probes.Banner = model.BannerResult{Attempted: true, DurationMs: 8000, Err: "read tcp: i/o timeout"}
	f, ok := codes(bannerRules(r))["L7_SWALLOWED"]
	if !ok {
		t.Fatal("expected L7_SWALLOWED")
	}
	if f.Severity != model.SevCritical {
		t.Fatalf("severity = %q", f.Severity)
	}
	if !strings.Contains(f.Detail, "Fake-IP TUN") {
		t.Fatalf("detail = %q", f.Detail)
	}
}

func TestBannerRulesOK(t *testing.T) {
	r := baseReport()
	r.Target.Port = 22
	r.Probes.Banner = model.BannerResult{Attempted: true, OK: true, Bytes: 20, Preview: "SSH-2.0-OpenSSH_9.0"}
	if severityOf(bannerRules(r), "L7_BANNER_OK") != model.SevOK {
		t.Fatal("expected an OK banner finding")
	}
}

func TestBannerRulesNonTimeoutFailure(t *testing.T) {
	r := baseReport()
	r.Target.Port = 22
	r.Probes.Banner = model.BannerResult{Attempted: true, Err: "connection reset by peer"}
	if _, ok := codes(bannerRules(r))["L7_BANNER_FAIL"]; !ok {
		t.Fatal("expected L7_BANNER_FAIL")
	}
}

func TestBannerRulesNotAttempted(t *testing.T) {
	r := baseReport()
	if got := bannerRules(r); got != nil {
		t.Fatalf("bannerRules = %v, want nil", got)
	}
}

// ----------------------------------------------------------------- tls rules

func TestTLSRulesMITM(t *testing.T) {
	r := baseReport()
	r.Probes.TLS = model.TLSResult{
		Attempted: true, OK: true, MITMSuspect: true,
		MITMReason: "issuer contains mitmproxy", LeafIssuer: "mitmproxy",
	}
	if severityOf(tlsRules(r, Input{Report: r}), "TLS_MITM") != model.SevCritical {
		t.Fatal("TLS_MITM must be critical")
	}
}

func TestTLSRulesOK(t *testing.T) {
	r := baseReport()
	r.Probes.TLS = model.TLSResult{Attempted: true, OK: true, Verified: true, Version: "TLS1.3"}
	if severityOf(tlsRules(r, Input{Report: r}), "TLS_OK") != model.SevOK {
		t.Fatal("expected TLS_OK")
	}
}

func TestTLSRulesUnverified(t *testing.T) {
	r := baseReport()
	r.Probes.TLS = model.TLSResult{Attempted: true, OK: true, VerifyErr: "x509: unknown authority"}
	if severityOf(tlsRules(r, Input{Report: r}), "TLS_UNVERIFIED") != model.SevWarn {
		t.Fatal("expected TLS_UNVERIFIED")
	}
}

func TestTLSRulesFail(t *testing.T) {
	r := baseReport()
	r.Probes.TLS = model.TLSResult{Attempted: true, Err: "connection reset"}
	if severityOf(tlsRules(r, Input{Report: r}), "TLS_FAIL") != model.SevCritical {
		t.Fatal("TLS_FAIL must be critical")
	}
}

func TestTLSRulesSkipped(t *testing.T) {
	r := baseReport()
	r.Probes.TLS = model.TLSResult{SkippedReason: "port 22 is plaintext"}
	fs := tlsRules(r, Input{Report: r})
	if len(fs) != 1 || fs[0].Code != "TLS_SKIPPED" {
		t.Fatalf("tlsRules = %v", fs)
	}
}

// ---------------------------------------------------------------- http rules

func TestHTTPRules(t *testing.T) {
	tests := []struct {
		status   int
		wantCode string
		wantSev  model.Severity
	}{
		{200, "HTTP_OK", model.SevOK},
		{401, "HTTP_AUTH_REQUIRED", model.SevOK},
		{403, "HTTP_AUTH_REQUIRED", model.SevOK},
		{404, "HTTP_4XX", model.SevInfo},
		{500, "HTTP_5XX", model.SevWarn},
	}
	for _, tc := range tests {
		r := baseReport()
		r.Probes.HTTP = []model.HTTPResult{{Label: "h1-direct", OK: true, Status: tc.status, StatusText: "x", Proto: "HTTP/1.1"}}
		fs := httpRules(r)
		if severityOf(fs, tc.wantCode) != tc.wantSev {
			t.Errorf("status %d: want %s/%s, got %v", tc.status, tc.wantCode, tc.wantSev, fs)
		}
	}
}

func TestHTTPRulesFailure(t *testing.T) {
	r := baseReport()
	r.Probes.HTTP = []model.HTTPResult{{Label: "h2-direct", Err: "EOF"}}
	if severityOf(httpRules(r), "HTTP_FAIL") != model.SevCritical {
		t.Fatal("HTTP_FAIL must be critical")
	}
}

// -------------------------------------------------------------- stream rules

func TestStreamRulesWS(t *testing.T) {
	r := baseReport()
	r.Probes.WS = model.WSResult{Attempted: true, OK: true, Status: 101, Path: "/ws"}
	if severityOf(streamRules(r, Input{Report: r, EnableWS: true}), "WS_OK") != model.SevOK {
		t.Fatal("expected WS_OK")
	}

	for _, status := range []int{400, 401, 403, 404, 405, 426} {
		r.Probes.WS = model.WSResult{Attempted: true, Status: status, Path: "/", Note: "not offered"}
		if _, ok := codes(streamRules(r, Input{Report: r, EnableWS: true}))["WS_NOT_OFFERED"]; !ok {
			t.Fatalf("status %d must map to WS_NOT_OFFERED", status)
		}
	}

	r.Probes.WS = model.WSResult{Attempted: true, Status: 502, Err: "bad gateway"}
	if severityOf(streamRules(r, Input{Report: r, EnableWS: true}), "WS_FAIL") != model.SevWarn {
		t.Fatal("expected WS_FAIL")
	}

	if got := streamRules(r, Input{Report: r}); len(got) != 0 {
		t.Fatalf("stream rules must be silent when disabled, got %v", got)
	}
}

func TestWSNotOfferedStatus(t *testing.T) {
	for _, s := range []int{400, 401, 403, 404, 405, 426} {
		if !wsNotOfferedStatus(s) {
			t.Errorf("status %d must count as not-offered", s)
		}
	}
	for _, s := range []int{0, 200, 500, 502, 503} {
		if wsNotOfferedStatus(s) {
			t.Errorf("status %d must not count as not-offered", s)
		}
	}
}

func TestStreamRulesSSE(t *testing.T) {
	r := baseReport()
	r.Probes.SSE = model.SSEResult{Attempted: true, OK: true, Events: 3, FirstEventMs: 120, AliveAfterMs: 2000, Path: "/events"}
	if severityOf(streamRules(r, Input{Report: r, EnableSSE: true}), "SSE_OK") != model.SevOK {
		t.Fatal("expected SSE_OK")
	}

	r.Probes.SSE = model.SSEResult{Attempted: true, Status: 401, Note: "auth"}
	if _, ok := codes(streamRules(r, Input{Report: r, EnableSSE: true}))["SSE_NOT_OFFERED"]; !ok {
		t.Fatal("expected SSE_NOT_OFFERED")
	}

	r.Probes.SSE = model.SSEResult{Attempted: true, Status: 200, ContentType: "application/json", Note: "not a stream"}
	if severityOf(streamRules(r, Input{Report: r, EnableSSE: true}), "SSE_FAIL") != model.SevWarn {
		t.Fatal("expected SSE_FAIL")
	}
}

// ------------------------------------------------------------- process rules

func TestProcessRules(t *testing.T) {
	r := baseReport()
	r.Mode = "pid"
	r.Process = &model.ProcessInfo{
		PIDs:    []int{20005},
		Command: "opencode",
		Sockets: []model.Socket{
			{Proto: "TCP", PID: 20005, LocalAddr: "198.18.0.1", LocalPort: 1, RemoteAddr: "198.18.1.63", RemotePort: 443, State: "ESTABLISHED"},
			{Proto: "TCP", PID: 20005, LocalAddr: "100.64.10.20", LocalPort: 2, RemoteAddr: "100.64.10.200", RemotePort: 22, State: "ESTABLISHED"},
			{Proto: "TCP", PID: 20005, LocalAddr: "127.0.0.1", LocalPort: 3, RemoteAddr: "127.0.0.1", RemotePort: 50005, State: "ESTABLISHED"},
		},
	}
	fs := processRules(r)
	if _, ok := codes(fs)["PROC_TRAFFIC_FAKEIP"]; !ok {
		t.Fatal("expected PROC_TRAFFIC_FAKEIP")
	}
	if _, ok := codes(fs)["PROC_TRAFFIC_TAILSCALE"]; !ok {
		t.Fatal("expected PROC_TRAFFIC_TAILSCALE")
	}
}

func TestProcessRulesSplitPath(t *testing.T) {
	r := baseReport()
	r.Mode = "pid"
	r.Process = &model.ProcessInfo{
		PIDs:    []int{1},
		Command: "app",
		Sockets: []model.Socket{
			{RemoteAddr: "198.18.1.63", RemotePort: 443},
			{RemoteAddr: "1.2.3.4", RemotePort: 443},
		},
	}
	if _, ok := codes(processRules(r))["PROC_SPLIT_PATH"]; !ok {
		t.Fatal("expected PROC_SPLIT_PATH")
	}
}

func TestProcessRulesNoSockets(t *testing.T) {
	r := baseReport()
	r.Process = &model.ProcessInfo{PIDs: []int{1}}
	fs := processRules(r)
	if len(fs) != 1 || fs[0].Code != "PROC_NO_SOCKETS" {
		t.Fatalf("processRules = %v", fs)
	}
}

func TestProcessRulesError(t *testing.T) {
	r := baseReport()
	r.Process = &model.ProcessInfo{PIDs: []int{1}, Err: "lsof could not scope"}
	fs := processRules(r)
	if len(fs) != 1 || fs[0].Code != "PROC_INSPECT_FAILED" {
		t.Fatalf("processRules = %v", fs)
	}
}

func TestProcessRulesNil(t *testing.T) {
	if got := processRules(baseReport()); got != nil {
		t.Fatalf("processRules = %v, want nil", got)
	}
}

// ---------------------------------------------------------------- agent rules

func TestAgentRules(t *testing.T) {
	r := baseReport()
	r.Agents = []model.Agent{
		{PID: 1004, Kind: "mihomo", Name: "Clash Verge (mihomo core)"},
		{PID: 20003, Kind: "tailscale", Name: "Tailscale"},
	}
	in := Input{
		Report: r,
		Attribution: Attribution{
			Owner: "Clash Verge (mihomo core)", Kind: "fakeip-tun", PID: 1004,
			Confidence: "high", Basis: "fake-ip address",
		},
	}
	fs := agentRules(r, in)
	if _, ok := codes(fs)["AGENTS_RUNNING"]; !ok {
		t.Fatal("expected AGENTS_RUNNING")
	}
	if severityOf(fs, "MULTI_AGENT") != model.SevWarn {
		t.Fatal("two agent kinds must warn")
	}
	f, ok := codes(fs)["EGRESS_OWNER"]
	if !ok {
		t.Fatal("expected EGRESS_OWNER")
	}
	if !strings.Contains(f.Detail, "1004") {
		t.Fatalf("detail = %q", f.Detail)
	}
}

func TestAgentRulesSingle(t *testing.T) {
	r := baseReport()
	r.Agents = []model.Agent{{PID: 1, Kind: "mihomo", Name: "mihomo"}}
	fs := agentRules(r, Input{Report: r})
	if _, ok := codes(fs)["MULTI_AGENT"]; ok {
		t.Fatal("a single agent kind must not warn")
	}
}

func TestAgentRulesEmpty(t *testing.T) {
	if got := agentRules(baseReport(), Input{Report: baseReport()}); got != nil {
		t.Fatalf("agentRules = %v, want nil", got)
	}
}

// ------------------------------------------------------------- attribution

func TestAttributeInterface(t *testing.T) {
	agents := []model.Agent{
		{PID: 302, Kind: "clash", Name: "Clash Verge service", Args: "clash-verge-service"},
		{PID: 1004, Kind: "mihomo", Name: "Clash Verge (mihomo core)", Args: "verge-mihomo -d x -f y"},
		{PID: 20003, Kind: "tailscale", Name: "Tailscale"},
	}

	tun := &model.Interface{Name: "utun1024", Kind: "tun-fakeip", IPv4: []string{"198.18.0.1/30"}}
	route := &model.Route{Gateway: "198.18.0.1", Interface: "utun1024"}
	got := AttributeInterface(i18n.LangZH, tun, route, agents, []string{"Wi-Fi", "Tailscale", "Shadowrocket"})
	if got.Owner != "Clash Verge (mihomo core)" || got.PID != 1004 {
		t.Fatalf("attribution = %+v, want the mihomo core", got)
	}
	if got.Confidence != "medium" {
		t.Fatalf("confidence = %q, want medium (several clash-family processes)", got.Confidence)
	}

	ts := &model.Interface{Name: "utun8", Kind: "tailscale", IPv4: []string{"100.64.10.20/32"}}
	got = AttributeInterface(i18n.LangZH, ts, &model.Route{Interface: "utun8"}, agents, nil)
	if got.Kind != "tailscale" || got.PID != 20003 {
		t.Fatalf("tailscale attribution = %+v", got)
	}

	phys := &model.Interface{Name: "en0", Kind: "physical"}
	got = AttributeInterface(i18n.LangZH, phys, &model.Route{Interface: "en0"}, agents, nil)
	if got.Kind != "physical" || got.Confidence != "high" {
		t.Fatalf("physical attribution = %+v", got)
	}

	loop := &model.Interface{Name: "lo0", Kind: "loopback"}
	if got := AttributeInterface(i18n.LangZH, loop, nil, agents, nil); got.Kind != "loopback" {
		t.Fatalf("loopback attribution = %+v", got)
	}

	if got := AttributeInterface(i18n.LangZH, nil, nil, agents, nil); got.Confidence != "low" {
		t.Fatalf("nil interface attribution = %+v", got)
	}

	unknown := &model.Interface{Name: "utun9", Kind: "tun"}
	got = AttributeInterface(i18n.LangZH, unknown, nil, nil, nil)
	if got.Confidence != "low" {
		t.Fatalf("no agents must yield low confidence, got %+v", got)
	}
}

// ------------------------------------------------------------------ analyze

func TestAnalyzeSortsBySeverity(t *testing.T) {
	r := baseReport()
	r.Target.Port = 22
	r.DNS = model.DNSResult{FakeIP: true, Hijacked: true, SystemIPs: []string{"198.18.0.152"}}
	r.Routes = []model.Route{{Queried: "198.18.0.152", Gateway: "198.18.0.1", Interface: "utun1024"}}
	r.Probes.TCP = []model.TCPResult{{Mode: "direct", OK: true, RemoteIP: "198.18.0.152", LocalAgent: true}}
	r.Probes.Banner = model.BannerResult{Attempted: true, DurationMs: 8000, Err: "i/o timeout"}

	fs, verdict := Analyze(Input{Report: r})
	if len(fs) == 0 {
		t.Fatal("expected findings")
	}
	for i := 1; i < len(fs); i++ {
		if sevRank(fs[i-1].Severity) > sevRank(fs[i].Severity) {
			t.Fatalf("findings are not sorted by severity: %v", fs)
		}
	}
	if !strings.Contains(verdict, "阻断性问题") {
		t.Fatalf("verdict = %q", verdict)
	}
	if !strings.Contains(verdict, "L7_SWALLOWED") {
		t.Fatalf("verdict must name the blocking codes: %q", verdict)
	}
}

func TestAnalyzeCleanPath(t *testing.T) {
	r := baseReport()
	r.DNS = model.DNSResult{Host: "example.com", SystemIPs: []string{"1.2.3.4"}, ReferenceIPs: []string{"1.2.3.4"}}
	r.Probes.TCP = []model.TCPResult{{Mode: "direct", OK: true, RemoteIP: "1.2.3.4"}}
	r.Probes.TLS = model.TLSResult{Attempted: true, OK: true, Verified: true}
	r.Probes.HTTP = []model.HTTPResult{{Label: "h1-direct", OK: true, Status: 200}}

	_, verdict := Analyze(Input{Report: r})
	if verdict != "链路正常，未发现劫持、冲突或阻断" {
		t.Fatalf("verdict = %q", verdict)
	}
}

func TestAnalyzeWarnOnly(t *testing.T) {
	r := baseReport()
	r.Probes.TCP = []model.TCPResult{{Mode: "direct", OK: true, RemoteIP: "198.18.0.152", LocalAgent: true}}
	_, verdict := Analyze(Input{Report: r})
	if !strings.Contains(verdict, "风险点") {
		t.Fatalf("verdict = %q", verdict)
	}
}

func TestHostPortHelper(t *testing.T) {
	if got := HostPort("example.com", 443); got != "example.com:443" {
		t.Fatalf("HostPort = %q", got)
	}
	if got := HostPort("2001:db8::1", 443); got != "[2001:db8::1]:443" {
		t.Fatalf("HostPort = %q", got)
	}
	if got := HostPort("[2001:db8::1]", 443); got != "[2001:db8::1]:443" {
		t.Fatalf("HostPort = %q", got)
	}
}

func TestDNSRulesFakeIPButPathHealthy(t *testing.T) {
	r := baseReport()
	r.DNS = model.DNSResult{
		Host:         "github.com",
		SystemIPs:    []string{"198.18.0.152"},
		ReferenceIPs: []string{"1.2.3.4"},
		ReferenceVia: "doh:cloudflare-dns.com",
		FakeIP:       true,
		FakeIPReason: "198.18.0.0/15",
		Hijacked:     true,
		HijackReason: "system returned a fake-ip",
	}
	// TLS came up, so the proxy really did forward the connection.
	r.Probes.TLS = model.TLSResult{Attempted: true, OK: true, Verified: true}

	fs := dnsRules(r)
	if severityOf(fs, "DNS_FAKEIP") != model.SevWarn {
		t.Fatalf("DNS_FAKEIP = %q, want warn when the path works", severityOf(fs, "DNS_FAKEIP"))
	}
	if severityOf(fs, "DNS_HIJACKED") != model.SevWarn {
		t.Fatalf("DNS_HIJACKED = %q, want warn when the path works", severityOf(fs, "DNS_HIJACKED"))
	}
	f := codes(fs)["DNS_FAKEIP"]
	if !strings.Contains(f.Detail, "应用层已打通") {
		t.Fatalf("detail should say the path works: %q", f.Detail)
	}
}

func TestPathHealthy(t *testing.T) {
	cases := []struct {
		name string
		set  func(*model.Report)
		want bool
	}{
		{"nothing probed", func(r *model.Report) {}, false},
		{"banner ok", func(r *model.Report) {
			r.Probes.Banner = model.BannerResult{Attempted: true, OK: true}
		}, true},
		{"banner failed", func(r *model.Report) {
			r.Probes.Banner = model.BannerResult{Attempted: true, Err: "timeout"}
		}, false},
		{"tls ok", func(r *model.Report) {
			r.Probes.TLS = model.TLSResult{Attempted: true, OK: true}
		}, true},
		{"tls failed", func(r *model.Report) {
			r.Probes.TLS = model.TLSResult{Attempted: true, Err: "reset"}
		}, false},
		{"http ok", func(r *model.Report) {
			r.Probes.HTTP = []model.HTTPResult{{OK: true, Status: 200}}
		}, true},
		{"http failed", func(r *model.Report) {
			r.Probes.HTTP = []model.HTTPResult{{Err: "EOF"}}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := baseReport()
			tc.set(r)
			if got := pathHealthy(r); got != tc.want {
				t.Fatalf("pathHealthy = %v, want %v", got, tc.want)
			}
		})
	}
}

// ------------------------------------------------- root-owned proxy listener

func TestEnvRulesReachableProxyPortIsNotDead(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{HTTPProxy: "http://127.0.0.1:7890", SetKeys: []string{"HTTP_PROXY"}}
	// lsof (non-root) sees nothing, but the port answers a TCP connect.
	in := Input{Report: r, ProxyReachable: map[int]bool{7890: true}}
	fs := envRules(r, in)
	if _, ok := codes(fs)["ENV_PROXY_DEAD"]; ok {
		t.Fatalf("a reachable proxy port must never be reported dead: %v", fs)
	}
	f, ok := codes(fs)["ENV_PROXY_ROOT_LISTENER"]
	if !ok {
		t.Fatalf("expected ENV_PROXY_ROOT_LISTENER, got %v", fs)
	}
	if f.Severity != model.SevInfo {
		t.Fatalf("severity = %q, want info", f.Severity)
	}
	if !strings.Contains(f.Detail, "root") {
		t.Fatalf("detail must explain the root listener: %q", f.Detail)
	}
}

func TestEnvRulesUnreachableProxyPortIsDead(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{HTTPProxy: "http://127.0.0.1:7890", SetKeys: []string{"HTTP_PROXY"}}
	in := Input{Report: r, ProxyReachable: map[int]bool{7890: false}}
	fs := envRules(r, in)
	if severityOf(fs, "ENV_PROXY_DEAD") != model.SevCritical {
		t.Fatalf("a refused proxy port must stay critical: %v", fs)
	}
	if _, ok := codes(fs)["ENV_PROXY_ROOT_LISTENER"]; ok {
		t.Fatal("no root-listener hint when the port is really closed")
	}
}

func TestEnvRulesListeningPortWinsOverProbe(t *testing.T) {
	r := baseReport()
	r.Env = model.EnvProxy{HTTPProxy: "http://127.0.0.1:7890", SetKeys: []string{"HTTP_PROXY"}}
	r.Listeners = []model.Listener{{Command: "mihomo", PID: 1, Addr: "127.0.0.1", Port: 7890}}
	in := Input{Report: r, ProxyReachable: map[int]bool{7890: true}}
	fs := envRules(r, in)
	if _, ok := codes(fs)["ENV_PROXY_ROOT_LISTENER"]; ok {
		t.Fatal("a visible listener needs no root-listener hint")
	}
	if _, ok := codes(fs)["ENV_PROXY_DEAD"]; ok {
		t.Fatal("a visible listener must not be reported dead")
	}
}

// ------------------------------------------------------ proxy-only egress

func proxyOnlyReport() *model.Report {
	r := baseReport()
	r.Env = model.EnvProxy{
		HTTPSProxy: "http://127.0.0.1:7890",
		SetKeys:    []string{"HTTPS_PROXY"},
		NoProxy:    "127.0.0.1,localhost,::1",
	}
	r.Probes.TCP = []model.TCPResult{
		{Mode: "direct", OK: false, Err: "dial tcp: i/o timeout"},
		{Mode: "proxy", OK: true, ViaProxy: "http://127.0.0.1:7890", ProxyKind: "http-connect"},
	}
	return r
}

func TestEnvProxyPathOK(t *testing.T) {
	r := proxyOnlyReport()
	if envProxyPathOK(r) {
		t.Fatal("TCP alone is not enough: an application-layer probe must succeed")
	}
	r.Probes.HTTP = []model.HTTPResult{{Label: "h1-envproxy", Mode: "proxy", OK: true, Status: 200}}
	if !envProxyPathOK(r) {
		t.Fatal("a successful via-proxy HTTP probe must make the proxy path count as OK")
	}

	r2 := proxyOnlyReport()
	r2.Probes.TLSViaProxy = &model.TLSResult{Attempted: true, OK: true, Verified: true}
	if !envProxyPathOK(r2) {
		t.Fatal("a successful via-proxy TLS handshake must make the proxy path count as OK")
	}

	r3 := proxyOnlyReport()
	r3.Probes.HTTP = []model.HTTPResult{{Label: "h1-envproxy", Mode: "proxy", Err: "EOF"}}
	if envProxyPathOK(r3) {
		t.Fatal("a failed via-proxy HTTP probe must not make the proxy path OK")
	}

	r4 := baseReport()
	r4.Probes.TCP = []model.TCPResult{{Mode: "direct", OK: true}}
	if envProxyPathOK(r4) {
		t.Fatal("without an env proxy there is no proxy path")
	}
}

func TestTCPRulesDowngradeDirectFailureWhenProxyWorks(t *testing.T) {
	r := proxyOnlyReport()
	r.Probes.HTTP = []model.HTTPResult{{Label: "h1-envproxy", Mode: "proxy", OK: true, Status: 200}}
	fs := tcpRules(r, Input{Report: r})
	if _, ok := codes(fs)["TCP_FAIL"]; ok {
		t.Fatalf("a proxy-only environment must not raise TCP_FAIL: %v", fs)
	}
	f, ok := codes(fs)["TCP_DIRECT_BLOCKED_PROXY_OK"]
	if !ok {
		t.Fatalf("expected TCP_DIRECT_BLOCKED_PROXY_OK, got %v", fs)
	}
	if f.Severity != model.SevInfo {
		t.Fatalf("severity = %q, want info", f.Severity)
	}
}

func TestHTTPRulesSkipAndDowngrade(t *testing.T) {
	r := proxyOnlyReport()
	r.Probes.HTTP = []model.HTTPResult{
		{Label: "h1-direct", Mode: "direct", SkippedReason: "直连 TCP 已失败，跳过同样走直连的探测"},
		{Label: "h1-envproxy", Mode: "proxy", OK: true, Status: 200},
	}
	fs := httpRules(r)
	if _, ok := codes(fs)["HTTP_FAIL"]; ok {
		t.Fatalf("a skipped probe must not fail: %v", fs)
	}
	if severityOf(fs, "HTTP_SKIPPED") != model.SevInfo {
		t.Fatalf("expected an INFO HTTP_SKIPPED, got %v", fs)
	}
	if severityOf(fs, "HTTP_OK") != model.SevOK {
		t.Fatalf("the via-proxy probe must still be reported: %v", fs)
	}

	r2 := proxyOnlyReport()
	r2.Probes.HTTP = []model.HTTPResult{
		{Label: "h1-direct", Mode: "direct", Err: "dial tcp: i/o timeout"},
		{Label: "h1-envproxy", Mode: "proxy", OK: true, Status: 200},
	}
	fs2 := httpRules(r2)
	if _, ok := codes(fs2)["HTTP_FAIL"]; ok {
		t.Fatalf("direct failure with a working proxy path must not be critical: %v", fs2)
	}
	if severityOf(fs2, "HTTP_DIRECT_BLOCKED_PROXY_OK") != model.SevInfo {
		t.Fatalf("expected INFO HTTP_DIRECT_BLOCKED_PROXY_OK, got %v", fs2)
	}
}

func TestTLSRulesViaProxy(t *testing.T) {
	r := proxyOnlyReport()
	r.Probes.TLS = model.TLSResult{Attempted: false, SkippedReason: "直连 TCP 已失败"}
	r.Probes.TLSViaProxy = &model.TLSResult{
		Attempted: true, OK: true, Verified: true,
		Version: "TLS1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", ALPN: "h2",
		LeafIssuer: "CN=Let's Encrypt",
	}
	fs := tlsRules(r, Input{Report: r})
	if severityOf(fs, "TLS_VIA_PROXY_OK") != model.SevOK {
		t.Fatalf("expected TLS_VIA_PROXY_OK, got %v", fs)
	}
	if severityOf(fs, "TLS_SKIPPED") != model.SevInfo {
		t.Fatalf("expected an INFO TLS_SKIPPED, got %v", fs)
	}
	if _, ok := codes(fs)["TLS_FAIL"]; ok {
		t.Fatalf("a skipped direct handshake must not fail: %v", fs)
	}
}

func TestTLSRulesDirectFailureDowngradedWhenProxyWorks(t *testing.T) {
	r := proxyOnlyReport()
	r.Probes.TLS = model.TLSResult{Attempted: true, Err: "connection reset"}
	r.Probes.TLSViaProxy = &model.TLSResult{Attempted: true, OK: true, MITMSuspect: true, MITMReason: "self-signed"}
	fs := tlsRules(r, Input{Report: r})
	if _, ok := codes(fs)["TLS_FAIL"]; ok {
		t.Fatalf("direct failure with a working proxy path must not be critical: %v", fs)
	}
	if severityOf(fs, "TLS_DIRECT_BLOCKED_PROXY_OK") != model.SevInfo {
		t.Fatalf("expected INFO TLS_DIRECT_BLOCKED_PROXY_OK, got %v", fs)
	}
	if severityOf(fs, "TLS_VIA_PROXY_MITM") != model.SevCritical {
		t.Fatalf("the via-proxy MITM verdict must survive: %v", fs)
	}
}

func TestTLSRulesViaProxyFailure(t *testing.T) {
	r := proxyOnlyReport()
	r.Probes.TLS = model.TLSResult{Attempted: false, SkippedReason: "直连 TCP 已失败"}
	r.Probes.TLSViaProxy = &model.TLSResult{Attempted: true, Err: "handshake failure"}
	fs := tlsRules(r, Input{Report: r})
	if severityOf(fs, "TLS_VIA_PROXY_FAIL") != model.SevWarn {
		t.Fatalf("expected a WARN TLS_VIA_PROXY_FAIL, got %v", fs)
	}
}

func TestBannerRulesSkipped(t *testing.T) {
	r := baseReport()
	r.Probes.Banner = model.BannerResult{Attempted: false, SkippedReason: "直连 TCP 已失败"}
	fs := bannerRules(r)
	if len(fs) != 1 || fs[0].Code != "L7_BANNER_SKIPPED" {
		t.Fatalf("bannerRules = %v", fs)
	}
	if fs[0].Severity != model.SevInfo {
		t.Fatalf("severity = %q", fs[0].Severity)
	}
}

// ------------------------------------------------------- dual-stack split

func TestDNSRulesDualStackSplit(t *testing.T) {
	r := baseReport()
	r.DNS = model.DNSResult{
		Host:         "api.example.com",
		SystemIPs:    []string{"198.18.0.152", "2606:4700:4700::1111"},
		ReferenceIPs: []string{"1.2.3.4"},
		ReferenceVia: "doh:cloudflare-dns.com",
		FakeIP:       true,
		FakeIPReason: "198.18.0.0/15",
	}
	f, ok := codes(dnsRules(r))["DNS_DUALSTACK_SPLIT"]
	if !ok {
		t.Fatalf("expected DNS_DUALSTACK_SPLIT, got %v", dnsRules(r))
	}
	if f.Severity != model.SevWarn {
		t.Fatalf("severity = %q, want warn", f.Severity)
	}
	if !strings.Contains(f.Detail, "2606:4700:4700::1111") {
		t.Fatalf("detail = %q", f.Detail)
	}
}

func TestDNSRulesDualStackSplitNotFired(t *testing.T) {
	cases := []struct {
		name string
		ips  []string
	}{
		{"fake v4 only", []string{"198.18.0.152"}},
		{"real v4 and v6", []string{"1.2.3.4", "2606:4700:4700::1111"}},
		{"fake v4 and fake v6", []string{"198.18.0.152", "fc00::1"}},
		{"fake v4 and reserved v6", []string{"198.18.0.152", "fd00::1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := baseReport()
			r.DNS = model.DNSResult{Host: "api.example.com", SystemIPs: tc.ips}
			if _, ok := codes(dnsRules(r))["DNS_DUALSTACK_SPLIT"]; ok {
				t.Fatalf("DNS_DUALSTACK_SPLIT must not fire for %v", tc.ips)
			}
		})
	}
}

// --------------------------------------------------------- policy routing

func TestPolicyRules(t *testing.T) {
	r := baseReport()
	r.IPRules = []model.IPRule{
		{Priority: 0, From: "all", Table: "local"},
		{Priority: 100, From: "all", Action: "fwmark 0x1", Table: "100"},
		{Priority: 5270, From: "all", Table: "52"},
		{Priority: 32766, From: "all", Table: "main"},
		{Priority: 32767, From: "all", Table: "default"},
	}
	fs := policyRules(r)
	if len(fs) != 1 || fs[0].Code != "POLICY_ROUTING" {
		t.Fatalf("policyRules = %v", fs)
	}
	if fs[0].Severity != model.SevInfo {
		t.Fatalf("severity = %q, want info", fs[0].Severity)
	}
	if !strings.Contains(fs[0].Detail, "fwmark 0x1") || !strings.Contains(fs[0].Detail, "lookup 52") {
		t.Fatalf("detail = %q", fs[0].Detail)
	}
	if strings.Contains(fs[0].Detail, "lookup main") {
		t.Fatalf("stock rules must not be listed: %q", fs[0].Detail)
	}
}

func TestPolicyRulesOnlyStock(t *testing.T) {
	r := baseReport()
	r.IPRules = []model.IPRule{
		{Priority: 0, From: "all", Table: "local"},
		{Priority: 32766, From: "all", Table: "main"},
		{Priority: 32767, From: "all", Table: "default"},
	}
	if got := policyRules(r); got != nil {
		t.Fatalf("stock rules only must stay silent, got %v", got)
	}
	if got := policyRules(baseReport()); got != nil {
		t.Fatalf("no rules at all must stay silent, got %v", got)
	}
}

func TestAnalyzeIncludesPolicyRules(t *testing.T) {
	r := baseReport()
	r.IPRules = []model.IPRule{{Priority: 100, From: "all", Action: "fwmark 0x1", Table: "100"}}
	fs, _ := Analyze(Input{Report: r})
	if _, ok := codes(fs)["POLICY_ROUTING"]; !ok {
		t.Fatalf("Analyze must run the policy rules: %v", fs)
	}
}
