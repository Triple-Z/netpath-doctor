package render

import (
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

func tcpReport(t model.TCPResult) *model.Report {
	return &model.Report{
		Tool:     "netpath-doctor",
		Version:  "0.1.2",
		Mode:     "target",
		Platform: "linux/amd64",
		Lang:     string(i18n.LangEN),
		Target:   model.Target{Raw: "example.com:443", Host: "example.com", Port: 443, Scheme: "https"},
		Probes:   model.ProbeResults{TCP: []model.TCPResult{t}},
	}
}

func TestRenderShowsKernelNumbers(t *testing.T) {
	rtt, retrans := 12.5, 2
	rep := tcpReport(model.TCPResult{
		Mode: "direct", OK: true, DurationMs: 40,
		LocalAddr: "10.0.0.2:5000", RemoteAddr: "10.0.0.9:443",
		RTTMs: &rtt, Retransmits: &retrans, RTTScope: model.RTTScopeTarget,
	})
	out := Render(rep, diagnose.Attribution{}, Options{Lang: i18n.LangEN})
	if !strings.Contains(out, "rtt 12.50ms") || !strings.Contains(out, "retransmits 2") {
		t.Fatalf("the kernel numbers must be shown:\n%s", out)
	}
	if !strings.Contains(out, "to the address dialled") {
		t.Fatalf("a direct probe is scoped to the address dialled:\n%s", out)
	}
}

// The one thing a proxied RTT must never do is pretend to be the target's.
func TestRenderNeverCallsAProxyRTTTheTargetRTT(t *testing.T) {
	rtt, retrans := 3.25, 0
	rep := tcpReport(model.TCPResult{
		Mode: "proxy", OK: true, DurationMs: 40, ProxyKind: "http-connect",
		ViaProxy: "http://127.0.0.1:7890",
		RTTMs:    &rtt, Retransmits: &retrans, RTTScope: model.RTTScopeProxy,
	})
	out := Render(rep, diagnose.Attribution{}, Options{Lang: i18n.LangEN})
	if !strings.Contains(out, "to the proxy hop, not to the target") {
		t.Fatalf("a proxied probe must say what its RTT was measured against:\n%s", out)
	}
	if strings.Contains(out, "to the address dialled") {
		t.Fatalf("a proxied probe must not be described as scoped to the target:\n%s", out)
	}

	zh := Render(rep, diagnose.Attribution{}, Options{Lang: i18n.LangZH})
	if !strings.Contains(zh, "不是目标") {
		t.Fatalf("the Chinese rendering must say the same:\n%s", zh)
	}
}

func TestRenderOmitsKernelNumbersWhenUnavailable(t *testing.T) {
	rep := tcpReport(model.TCPResult{
		Mode: "direct", OK: true, DurationMs: 40,
		LocalAddr: "10.0.0.2:5000", RemoteAddr: "10.0.0.9:443",
	})
	out := Render(rep, diagnose.Attribution{}, Options{Lang: i18n.LangEN})
	if strings.Contains(out, "rtt") || strings.Contains(out, "retransmits") {
		t.Fatalf("an unmeasured probe must not print a kernel line:\n%s", out)
	}

	b, err := JSON(rep, diagnose.Attribution{})
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	for _, field := range []string{"rtt_ms", "retransmits", "rtt_scope"} {
		if strings.Contains(string(b), field) {
			t.Fatalf("%s must be absent from the JSON: %s", field, b)
		}
	}
}
