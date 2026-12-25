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

// The kernel trace of v0.2: addresses share the numbering of the report, enums
// and the kernel's own drop reasons survive, helper errors are scrubbed.
func TestShareCoversTheKernelTrace(t *testing.T) {
	reasons := []string{"NETFILTER_DROP", "IP_RPFILTER", "TC_EGRESS", "TC_INGRESS", "BPF_CGROUP_EGRESS",
		"QDISC_DROP", "NEIGH_FAILED", "IP_OUTNOROUTES", "PKT_TOO_BIG", "NO_SOCKET", "TCP_RESET"}
	rep, attr, _ := filled(t)
	rep.Agents[0].User = "alice"
	rep.Probes.TCP[0].RemoteAddr = "203.0.113.9:443"
	flow := model.KernelFlow{Scope: "probe", Mode: "direct", Outcome: "timeout", Reset: "received",
		Command: "alice", RequestedAddr: "203.0.113.9:443", LocalAddr: "192.168.77.9:51514",
		RemoteAddr: "203.0.113.9:443", WireAddr: "[2001:db8::77]:443", EgressIface: "enx021122334477", ReplyIface: "tun0"}
	for _, r := range reasons {
		flow.Drops = append(flow.Drops, model.KernelDrop{Reason: r, Iface: "eth0", Direction: "egress", Count: 1})
	}
	rep.KernelTrace = &model.KernelTrace{Status: "partial", ReasonCode: "load_failed", Features: []string{"tcp_state"},
		Err: "open /home/alice/bin/netpath-doctor-ebpf: permission denied", Flows: []model.KernelFlow{flow}}

	cli.ApplyRedaction(rep, attr, &cli.Options{Redact: true})
	kt := rep.KernelTrace
	got := kt.Flows[0]
	if kt.Status != "partial" || kt.ReasonCode != "load_failed" || kt.Features[0] != "tcp_state" ||
		got.Scope != "probe" || got.Mode != "direct" || got.Outcome != "timeout" || got.Reset != "received" || got.ReplyIface != "tun0" {
		t.Errorf("enum rewritten: %+v", kt)
	}
	for i, d := range got.Drops {
		if d.Reason != reasons[i] || d.Direction != "egress" || d.Iface != "eth0" {
			t.Errorf("drop rewritten: %+v, want %s", d, reasons[i])
		}
	}
	if got.RemoteAddr != rep.Probes.TCP[0].RemoteAddr || !strings.HasPrefix(got.RemoteAddr, "<pub-ip#") {
		t.Errorf("numbering differs: %q and %q", got.RemoteAddr, rep.Probes.TCP[0].RemoteAddr)
	}
	for format, text := range outputs(t, rep, *attr) {
		for _, leak := range []string{"alice", "203.0.113.9", "192.168.77.9", "db8::77", "021122334477"} {
			if strings.Contains(text, leak) {
				t.Errorf("%s output leaks %q", format, leak)
			}
		}
	}
}
