package render

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

func fixtureReport() *model.Report {
	return &model.Report{
		Tool:        "netpath-doctor",
		Version:     "0.1.0",
		GeneratedAt: time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC),
		Platform:    "darwin/arm64",
		Mode:        "target",
		// The Chinese assertions below exercise the zh catalogue; the English
		// rendering is covered by TestRenderEnglishHasNoCJK.
		Lang:     string(i18n.LangZH),
		Target:   model.Target{Raw: "github.com:22", Host: "github.com", Port: 22, Scheme: "tcp"},
		Env:      model.EnvProxy{NoProxy: "127.0.0.1,localhost,::1"},
		SysProxy: &model.SystemProxy{},
		DNSConfig: &model.DNSConfig{Resolvers: []model.Resolver{
			{Index: 1, Nameservers: []string{"114.114.114.114"}, Reach: "0x00000002 (Reachable)"},
		}},
		Agents: []model.Agent{
			{PID: 1004, Kind: "mihomo", Name: "Clash Verge (mihomo core)"},
			{PID: 20003, Kind: "tailscale", Name: "Tailscale"},
		},
		DNS: model.DNSResult{
			Host:         "github.com",
			SystemIPs:    []string{"198.18.0.152"},
			ReferenceIPs: []string{"1.2.3.4"},
			ReferenceVia: "doh:cloudflare-dns.com",
			FakeIP:       true,
			FakeIPReason: "198.18.0.152 is inside 198.18.0.0/15",
			Hijacked:     true,
			HijackReason: "系统解析返回 fake-IP",
			Sources: []model.DNSSource{
				{Name: "system", Kind: "system", IPs: []string{"198.18.0.152"}, DurationMs: 5},
				{Name: "udp:114.114.114.114", Kind: "udp", IPs: []string{"198.18.0.152"}, DurationMs: 1},
				{Name: "doh:cloudflare-dns.com", Kind: "doh", IPs: []string{"1.2.3.4"}, DurationMs: 500},
			},
		},
		Routes: []model.Route{{
			Queried: "198.18.0.152", Destination: "198.18.0.152", Gateway: "198.18.0.1",
			Interface: "utun1024", Flags: []string{"UP", "GATEWAY"}, MTU: 1500, Source: "route -n get",
		}},
		Interfaces: []model.Interface{{
			Name: "utun1024", Kind: "tun-fakeip", MTU: 1500, IPv4: []string{"198.18.0.1/30"},
		}},
		Probes: model.ProbeResults{
			TCP: []model.TCPResult{{
				Mode: "direct", OK: true, DurationMs: 0.4,
				LocalAddr: "198.18.0.1:53571", RemoteAddr: "198.18.0.152:22",
				RemoteIP: "198.18.0.152", LocalAgent: true,
			}},
			Banner: model.BannerResult{Attempted: true, DurationMs: 8000, Err: "i/o timeout"},
			TLS:    model.TLSResult{SkippedReason: "端口 22 按明文处理"},
		},
		Findings: []model.Finding{
			{Severity: model.SevCritical, Code: "L7_SWALLOWED", Title: "连接被吞", Detail: "detail", Action: "action"},
			{Severity: model.SevWarn, Code: "MULTI_AGENT", Title: "多代理", Detail: "detail"},
			{Severity: model.SevInfo, Code: "AGENTS_RUNNING", Title: "进程", Detail: "detail"},
			{Severity: model.SevOK, Code: "ENV_PROXY_NONE", Title: "无代理", Detail: "detail"},
		},
		Verdict:    "链路存在 1 个阻断性问题：L7_SWALLOWED",
		DurationMs: 8700,
	}
}

func fixtureAttribution() diagnose.Attribution {
	return diagnose.Attribution{
		Owner: "Clash Verge (mihomo core)", Kind: "fakeip-tun", PID: 1004,
		Confidence: "medium", Basis: "地址落在 fake-ip 段",
	}
}

func TestRenderTopologyPlain(t *testing.T) {
	out := Render(fixtureReport(), fixtureAttribution(), Options{Color: false})
	if strings.Contains(out, "\x1b[") {
		t.Fatal("colour must be disabled when Options.Color is false")
	}
	for _, want := range []string{
		"NetPath-Doctor 0.1.0",
		"darwin/arm64",
		"github.com:22",
		"环境变量代理",
		"系统代理",
		"DNS 解析链",
		"路由命中",
		"出口网卡",
		"TCP 三次握手",
		"应用层首包",
		"TLS 握手",
		"HTTP/1.1 & HTTP/2",
		"WebSocket 升级",
		"SSE 流式保活",
		"诊断结论",
		"L7_SWALLOWED",
		"MULTI_AGENT",
		"总结",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q", want)
		}
	}
	if !strings.Contains(out, "utun1024") {
		t.Error("output must name the egress interface")
	}
	if !strings.Contains(out, "Clash Verge (mihomo core)") {
		t.Error("output must name the owning daemon")
	}
	if !strings.Contains(out, "⚠") {
		t.Error("output must mark warnings")
	}
	if !strings.Contains(out, "✗") {
		t.Error("output must mark failures")
	}
}

func TestRenderTopologyColour(t *testing.T) {
	out := Render(fixtureReport(), fixtureAttribution(), Options{Color: true})
	if !strings.Contains(out, "\x1b[") {
		t.Fatal("colour must be emitted when Options.Color is true")
	}
}

func TestRenderTargetLineVariants(t *testing.T) {
	r := fixtureReport()
	r.Target = model.Target{Raw: "https://api.anthropic.com/v1/messages", Host: "api.anthropic.com", Port: 443, Scheme: "https", Path: "/v1/messages"}
	out := Render(r, fixtureAttribution(), Options{})
	if !strings.Contains(out, "https://api.anthropic.com:443/v1/messages") {
		t.Fatalf("URL target line wrong:\n%s", firstLines(out, 4))
	}

	r.Target = model.Target{Raw: "github.com", Host: "github.com", Port: 443, Scheme: "https", Path: "/"}
	out = Render(r, fixtureAttribution(), Options{})
	if strings.Contains(firstLines(out, 4), "https://") {
		t.Fatalf("a bare host must not be rendered as a URL:\n%s", firstLines(out, 4))
	}
}

func TestRenderProcessMode(t *testing.T) {
	r := fixtureReport()
	r.Mode = "pid"
	r.Process = &model.ProcessInfo{
		Requested: "opencode",
		PIDs:      []int{20005},
		Command:   "opencode",
		Sockets: []model.Socket{
			{Proto: "TCP", PID: 20005, LocalAddr: "198.18.0.1", LocalPort: 50002, RemoteAddr: "198.18.1.63", RemotePort: 443, State: "ESTABLISHED"},
			{Proto: "TCP", PID: 20005, LocalAddr: "100.64.10.20", LocalPort: 50003, RemoteAddr: "100.64.10.200", RemotePort: 22, State: "ESTABLISHED"},
			{Proto: "TCP", PID: 20005, LocalAddr: "127.0.0.1", LocalPort: 50001, State: "LISTEN"},
		},
	}
	out := Render(r, diagnose.Attribution{}, Options{})
	if !strings.Contains(out, "opencode") {
		t.Fatal("process name must be shown")
	}
	if !strings.Contains(out, "198.18.1.63:443") {
		t.Fatal("socket endpoints must be shown")
	}
	if !strings.Contains(out, "fake-IP") {
		t.Fatal("fake-ip sockets must be flagged")
	}
	if !strings.Contains(out, "Tailscale") {
		t.Fatal("CGNAT sockets must be annotated")
	}
}

func TestRenderProcessModeError(t *testing.T) {
	r := fixtureReport()
	r.Mode = "pid"
	r.Process = &model.ProcessInfo{PIDs: []int{1}, Err: "lsof could not scope to pid 1"}
	out := Render(r, diagnose.Attribution{}, Options{})
	if !strings.Contains(out, "lsof could not scope") {
		t.Fatal("the process error must be surfaced")
	}
}

func TestRenderSectionsSkipEmpty(t *testing.T) {
	r := &model.Report{
		Tool: "netpath-doctor", Version: "0.1.0", Mode: "target",
		GeneratedAt: time.Now(),
		Target:      model.Target{Host: "example.com", Port: 443},
		DNS:         model.DNSResult{Skipped: true, SkippedReason: "target is an IP literal"},
	}
	out := Render(r, diagnose.Attribution{}, Options{})
	if !strings.Contains(out, "target is an IP literal") {
		t.Fatal("the DNS skip reason must be rendered")
	}
}

func TestRenderFindingsSeverityTags(t *testing.T) {
	out := Render(fixtureReport(), fixtureAttribution(), Options{})
	for _, tag := range []string{"[CRIT]", "[WARN]", "[INFO]", "[ OK ]"} {
		if !strings.Contains(out, tag) {
			t.Errorf("missing severity tag %q", tag)
		}
	}
}

func TestRenderNoFindings(t *testing.T) {
	r := fixtureReport()
	r.Findings = nil
	out := Render(r, diagnose.Attribution{}, Options{})
	if !strings.Contains(out, "(无)") {
		t.Fatal("an empty finding list must say so")
	}
}

func TestJSON(t *testing.T) {
	r := fixtureReport()
	b, err := JSON(r, fixtureAttribution())
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"tool", "version", "platform", "mode", "lang", "target", "dns", "probes", "findings", "verdict", "attribution"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("JSON is missing the %q key", key)
		}
	}
	if decoded["verdict"] != r.Verdict {
		t.Errorf("verdict = %v", decoded["verdict"])
	}
}

func TestJSONNilAttribution(t *testing.T) {
	b, err := JSON(fixtureReport(), nil)
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if !strings.Contains(string(b), "\"tool\"") {
		t.Fatal("report fields must still be present")
	}
}

func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
