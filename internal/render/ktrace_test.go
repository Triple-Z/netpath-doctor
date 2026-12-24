package render

import (
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

func section(kt *model.KernelTrace, mode string, lang i18n.Lang) string {
	var b strings.Builder
	for _, s := range ktraceSection(&model.Report{Mode: mode, KernelTrace: kt}, lang) {
		for _, it := range s.Items {
			b.WriteString(it.Prefix + it.Text + " " + it.Note + "\n")
		}
	}
	return b.String()
}

func TestKtraceSectionOnlyWithEBPF(t *testing.T) {
	r := &model.Report{Mode: "target"}
	before := Render(r, diagnose.Attribution{}, Options{Lang: i18n.LangEN})
	if strings.Contains(before, "Kernel") || !strings.Contains(before, "[13] ") {
		t.Errorf("default output changed:\n%s", before)
	}
	r.KernelTrace = &model.KernelTrace{Status: ktrace.StatusOK}
	if after := Render(r, diagnose.Attribution{}, Options{Lang: i18n.LangEN}); !strings.Contains(after, "[9] Kernel Trace (eBPF)") {
		t.Errorf("section missing:\n%s", after)
	}
}

func TestKtraceSectionFlows(t *testing.T) {
	drop := model.KernelFlow{Scope: "probe", Mode: "direct", LocalAddr: "192.168.1.10:5000", RemoteAddr: "203.0.113.9:22",
		Outcome: ktrace.OutcomeTimeout, DurationMs: 8000, Retransmits: 3, SameNetNS: true,
		Drops: []model.KernelDrop{{Reason: "NETFILTER_DROP", Count: 4}}}
	kt := &model.KernelTrace{Status: ktrace.StatusOK, Features: ktrace.Features, Flows: []model.KernelFlow{drop}}
	want := "✗direct  192.168.1.10:5000 → 203.0.113.9:22  [timeout] 8000.0ms  no SYN reached a network interface; 3 retransmits; dropped here ×4: NETFILTER_DROP\n"
	if got := section(kt, "target", i18n.LangEN); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// With losses the section must not claim that no SYN was sent.
	kt.LostEvents = 5
	if got := section(kt, "target", i18n.LangEN); strings.Contains(got, "no SYN reached") || !strings.Contains(got, "5 events were lost") {
		t.Errorf("got %q", got)
	}
}

func TestKtraceSectionWatch(t *testing.T) {
	kt := &model.KernelTrace{Status: ktrace.StatusOK, Features: ktrace.WantedFeatures(ktrace.ModeWatch), WindowMs: 10000}
	if got := section(kt, "pid", i18n.LangZH); !strings.Contains(got, "没有新建 TCP 连接") || !strings.Contains(got, "不含 QUIC") {
		t.Errorf("got %q", got)
	}
	kt.LostEvents = 1
	if got := section(kt, "pid", i18n.LangEN); strings.Contains(got, "no TCP connection was opened") {
		t.Errorf("absence claimed in spite of losses: %q", got)
	}
	kt.LostEvents = 0
	for i := 0; i < 40; i++ {
		kt.Flows = append(kt.Flows, model.KernelFlow{Scope: "watch", Command: "app", PID: 42, Outcome: ktrace.OutcomeClosed, SameNetNS: i != 0})
	}
	kt.Flows[39].Outcome = ktrace.OutcomeRefused
	got := section(kt, "pid", i18n.LangEN)
	if !strings.Contains(got, "10 more, see --json") || !strings.Contains(got, "✗app(42)") || !strings.Contains(got, "other network namespace") {
		t.Errorf("got %q", got)
	}
}

func TestKtraceSectionUnavailable(t *testing.T) {
	for _, c := range ktrace.Reasons {
		got := section(&model.KernelTrace{Status: ktrace.StatusUnavailable, ReasonCode: c, Err: "detail"}, "target", i18n.LangEN)
		if !strings.HasPrefix(got, "not available: ") || strings.Contains(got, "ktrace.reason") || !strings.Contains(got, "detail") {
			t.Errorf("%s: %q", c, got)
		}
	}
}

// An answer on a device that is gone is still an answer, and packets that
// could not be read take the "not seen" conclusions away.
func TestKtraceSectionReplyWithoutName(t *testing.T) {
	f := model.KernelFlow{Scope: "probe", Mode: "direct", LocalAddr: "192.168.1.10:5000", RemoteAddr: "203.0.113.9:22",
		Outcome: ktrace.OutcomeTimeout, SynSent: 2, ReplySeen: true, ReplyIfIndex: 7, SameNetNS: true}
	kt := &model.KernelTrace{Status: ktrace.StatusOK, Features: ktrace.Features, Flows: []model.KernelFlow{f}}
	got := section(kt, "target", i18n.LangEN)
	if !strings.Contains(got, "reply via interface #7") {
		t.Errorf("got %q", got)
	}
	kt.UnparsedPackets = 3
	if got := section(kt, "target", i18n.LangEN); !strings.Contains(got, "3 TCP packets could not be read") {
		t.Errorf("got %q", got)
	}
	// An ambiguous flow shows neither that no SYN was sent nor what was
	// recorded for it: it may belong to the connection that claims the same
	// addresses.
	kt.UnparsedPackets = 0
	kt.Flows[0].Ambiguous = true
	kt.Flows[0].SynSent, kt.Flows[0].ReplySeen, kt.Flows[0].ReplyIface = 0, true, "eth0"
	kt.Flows[0].Reset = ktrace.ResetReceived
	kt.Flows[0].Drops = []model.KernelDrop{{Reason: "NETFILTER_DROP", Count: 2}}
	ambiguous := section(kt, "target", i18n.LangEN)
	for _, fact := range []string{"no SYN reached", "SYN ×", "reply via", "RST via", "dropped here"} {
		if strings.Contains(ambiguous, fact) {
			t.Errorf("%q in %q", fact, ambiguous)
		}
	}
	if !strings.Contains(ambiguous, "two connections claim these addresses") {
		t.Errorf("got %q", ambiguous)
	}
}
