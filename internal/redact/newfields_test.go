package redact_test

import (
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/cli"
	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// The fields v0.1.2 adds must be wired into redaction exactly like the older
// ones: the enum-like additions are machine fields and must survive, the
// numeric kernel values are not strings and stay untouched, and everything
// around them keeps being pseudonymised in both output formats.
func TestShareCoversTheKernelFields(t *testing.T) {
	rtt, retrans := 12.5, 3
	rep, attr, _ := filled(t)
	rep.Probes.TCP[0] = model.TCPResult{
		Mode: "direct", OK: true, DurationMs: 40,
		LocalAddr: "10.0.0.2:5000", RemoteAddr: "203.0.113.9:443", RemoteIP: "203.0.113.9",
		RTTMs: &rtt, Retransmits: &retrans, RTTScope: model.RTTScopeTarget,
	}
	attr.Evidence = diagnose.EvidenceProcFDInfo
	attr.Owner = "sing-box"
	attr.Basis = "/proc/4242/fdinfo/7 reports iff: tun0, held by pid 4242 (sing-box)"

	cli.ApplyRedaction(rep, attr, &cli.Options{Redact: true})
	out := outputs(t, rep, *attr)

	if got := rep.Probes.TCP[0].RTTScope; got != model.RTTScopeTarget {
		t.Errorf("rtt_scope is a machine field, got %q", got)
	}
	if attr.Evidence != diagnose.EvidenceProcFDInfo {
		t.Errorf("attribution evidence is a machine field, got %q", attr.Evidence)
	}
	if rep.Probes.TCP[0].RTTMs == nil || *rep.Probes.TCP[0].RTTMs != rtt {
		t.Errorf("rtt_ms must survive redaction untouched: %+v", rep.Probes.TCP[0])
	}
	if rep.Probes.TCP[0].Retransmits == nil || *rep.Probes.TCP[0].Retransmits != retrans {
		t.Errorf("retransmits must survive redaction untouched: %+v", rep.Probes.TCP[0])
	}
	for format, text := range out {
		for _, leak := range []string{"10.0.0.2", "203.0.113.9"} {
			if strings.Contains(text, leak) {
				t.Errorf("%s output leaks %q", format, leak)
			}
		}
	}
}
