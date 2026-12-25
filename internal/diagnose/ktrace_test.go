package diagnose

import (
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

const target = "203.0.113.9:22"

// traced is a direct probe that got no answer although the SYN left on eth0.
func traced(edit func(r *model.Report, f *model.KernelFlow)) *model.Report {
	r := &model.Report{Mode: "target", Lang: "en",
		Target:     model.Target{Host: "203.0.113.9", Port: 22},
		Routes:     []model.Route{{Queried: "203.0.113.9", Interface: "eth0"}},
		Interfaces: []model.Interface{{Name: "eth0", Kind: "physical"}, {Name: "tun0", Kind: "tun"}, {Name: "tailscale0", Kind: "tailscale"}},
		Probes:     model.ProbeResults{TCP: []model.TCPResult{{Mode: "direct", Err: "i/o timeout"}}},
		KernelTrace: &model.KernelTrace{Status: ktrace.StatusOK, Features: ktrace.Features,
			Flows: []model.KernelFlow{{ID: 1, Scope: ktrace.ModeProbe, Mode: "direct", RequestedAddr: target,
				RemoteAddr: target, Outcome: ktrace.OutcomeTimeout, SynSent: 4, Retransmits: 3, EgressIface: "eth0", SameNetNS: true}}}}
	if edit != nil {
		edit(r, &r.KernelTrace.Flows[0])
	}
	return r
}

func handshake(iface string) func(*model.Report, *model.KernelFlow) {
	return func(r *model.Report, f *model.KernelFlow) {
		r.Probes.TCP[0] = model.TCPResult{Mode: "direct", OK: true}
		f.Outcome, f.SynSent, f.Retransmits, f.EgressIface, f.ReplyIface = ktrace.OutcomeClosed, 1, 0, iface, iface
		r.Routes[0].Interface = iface
	}
}

func dropped(reason, dir, iface string) func(*model.Report, *model.KernelFlow) {
	return func(_ *model.Report, f *model.KernelFlow) {
		f.Drops = []model.KernelDrop{{Reason: reason, Direction: dir, Iface: iface, Count: 4}}
		if dir == ktrace.DirEgress {
			f.SynSent, f.EgressIface = 0, ""
		}
	}
}

func refused(_ *model.Report, f *model.KernelFlow) {
	f.Outcome, f.Reset, f.ReplyIface = ktrace.OutcomeRefused, ktrace.ResetReceived, "eth0"
}

func both(edits ...func(*model.Report, *model.KernelFlow)) func(*model.Report, *model.KernelFlow) {
	return func(r *model.Report, f *model.KernelFlow) {
		for _, e := range edits {
			e(r, f)
		}
	}
}

func lost(r *model.Report, _ *model.KernelFlow) { r.KernelTrace.LostEvents = 1 }

// want is "CODE:severity" for every kernel trace finding, in order.
func TestKtraceRules(t *testing.T) {
	proxyWorks := func(r *model.Report, _ *model.KernelFlow) {
		r.Env.HTTPSProxy = "http://127.0.0.1:7890"
		r.Probes.TCP = append(r.Probes.TCP, model.TCPResult{Mode: "proxy", OK: true})
		r.Probes.HTTP = []model.HTTPResult{{Mode: "proxy", OK: true}}
	}
	partial := func(reason string, features ...string) func(*model.Report, *model.KernelFlow) {
		return func(r *model.Report, _ *model.KernelFlow) {
			r.KernelTrace.Status, r.KernelTrace.ReasonCode, r.KernelTrace.Features = ktrace.StatusPartial, reason, features
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*model.Report, *model.KernelFlow)
		want string
	}{
		// "Nothing came back" is a claim about something that was not seen.
		{"no reply", nil, "KTRACE_SYN_NO_REPLY:warn"},
		{"no reply, short timeout", func(_ *model.Report, f *model.KernelFlow) { f.Outcome = ktrace.OutcomeAborted }, "KTRACE_SYN_NO_REPLY:warn"},
		{"no reply, but the proxy works", proxyWorks, "KTRACE_SYN_NO_REPLY:info"},
		{"no reply, events lost", lost, ""},
		{"no reply, helper died", partial(ktrace.ReasonHelperExited, ktrace.Features...), ""},
		{"no reply, helper hung", partial(ktrace.ReasonTimeout, ktrace.Features...), ""},
		{"no reply, drops not observed", partial(ktrace.ReasonKernelUnsupported, "tcp_state", "device_path"), ""},
		{"no reply, but a SYN-ACK was seen", func(_ *model.Report, f *model.KernelFlow) {
			f.ReplyIface, f.ReplySeen, f.ReplyIfIndex = "eth0", true, 2
		}, ""},
		{"no reply, but a SYN-ACK was seen on a device that is gone", func(_ *model.Report, f *model.KernelFlow) {
			f.ReplySeen, f.ReplyIfIndex = true, 7
		}, ""},
		{"no reply, packets that could not be read", func(r *model.Report, _ *model.KernelFlow) {
			r.KernelTrace.UnparsedPackets = 3
		}, ""},
		{"no reply, but another connection claims the addresses", func(_ *model.Report, f *model.KernelFlow) {
			f.Ambiguous = true
		}, ""},
		{"facts of an ambiguous flow are not evidence", func(_ *model.Report, f *model.KernelFlow) {
			f.Ambiguous = true
			f.Drops = []model.KernelDrop{{Reason: "NETFILTER_DROP", Direction: ktrace.DirEgress, Count: 2}}
		}, ""},
		{"a reset of an ambiguous flow is not evidence", func(_ *model.Report, f *model.KernelFlow) {
			f.Ambiguous = true
			f.Outcome, f.Reset, f.ReplyIface = ktrace.OutcomeRefused, ktrace.ResetReceived, "eth0"
		}, ""},
		{"no reply, dropped for a reason that proves nothing", func(_ *model.Report, f *model.KernelFlow) {
			f.Drops = []model.KernelDrop{{Reason: "TCP_OLD_ACK", Direction: ktrace.DirIngress, Count: 1}}
		}, ""},
		{"nothing seen at all", func(_ *model.Report, f *model.KernelFlow) { f.SynSent, f.EgressIface = 0, "" }, ""},

		// Positive evidence stays valid when events were lost.
		{"local drop", dropped("NETFILTER_DROP", ktrace.DirEgress, ""), "KTRACE_LOCAL_DROP:critical"},
		{"local drop, events lost", both(dropped("NETFILTER_DROP", ktrace.DirEgress, ""), lost), "KTRACE_LOCAL_DROP:critical"},
		{"local drop of the reply", dropped("IP_RPFILTER", ktrace.DirIngress, "eth0"), "KTRACE_LOCAL_DROP:critical"},
		{"local drop, later connected", both(dropped("QDISC_DROP", ktrace.DirEgress, "eth0"), handshake("eth0")), "KTRACE_LOCAL_DROP:info"},
		{"local drop, but the proxy works", both(dropped("NETFILTER_DROP", ktrace.DirEgress, ""), proxyWorks), "KTRACE_LOCAL_DROP:info"},
		{"other drop reasons are JSON only", dropped("NO_SOCKET", ktrace.DirEgress, ""), ""},

		{"refused", refused, "KTRACE_RST_RECEIVED:warn"},
		{"refused, events lost", both(refused, lost), "KTRACE_RST_RECEIVED:warn"},
		{"reset after the handshake", both(handshake("eth0"), func(_ *model.Report, f *model.KernelFlow) {
			f.Reset = ktrace.ResetReceived
		}), ""},

		{"handshake through a TUN", handshake("tun0"), "KTRACE_TUN_HANDLED:info"},
		{"handshake through Tailscale", handshake("tailscale0"), "KTRACE_TUN_HANDLED:info"},
		{"handshake through a TUN, events lost", both(handshake("tun0"), lost), "KTRACE_TUN_HANDLED:info"},
		{"handshake through a NIC", handshake("eth0"), ""},
		{"asymmetric", both(handshake("tun0"), func(_ *model.Report, f *model.KernelFlow) { f.ReplyIface = "eth0" }), ""},

		{"other interface than predicted", both(handshake("eth0"), func(r *model.Report, _ *model.KernelFlow) {
			r.Routes[0].Interface = "tun0"
		}), "KTRACE_ROUTE_MISMATCH:warn"},
		{"other interface, events lost", both(handshake("eth0"), lost, func(r *model.Report, _ *model.KernelFlow) {
			r.Routes[0].Interface = "tun0"
		}), "KTRACE_ROUTE_MISMATCH:warn"},
		{"no prediction", both(handshake("eth0"), func(r *model.Report, _ *model.KernelFlow) { r.Routes = nil }), ""},

		// A rewritten destination explains another interface by itself.
		{"cgroup hook", both(handshake("lo"), func(r *model.Report, f *model.KernelFlow) {
			f.RemoteAddr, r.Routes[0].Interface = "127.0.0.1:7892", "eth0"
		}), "KTRACE_DST_REWRITTEN:info"},
		{"NAT redirect", both(handshake("lo"), func(_ *model.Report, f *model.KernelFlow) { f.WireAddr = "127.0.0.1:7892" }), "KTRACE_DST_REWRITTEN:info"},
		{"NAT redirect, events lost", both(handshake("lo"), lost, func(_ *model.Report, f *model.KernelFlow) { f.WireAddr = "127.0.0.1:7892" }), "KTRACE_DST_REWRITTEN:info"},

		{"unavailable", func(r *model.Report, _ *model.KernelFlow) {
			*r.KernelTrace = model.KernelTrace{Status: ktrace.StatusUnavailable, ReasonCode: ktrace.ReasonNoBTF}
		}, "KTRACE_UNAVAILABLE:info"},
		{"no --ebpf", func(r *model.Report, _ *model.KernelFlow) { r.KernelTrace = nil }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := traced(tc.edit)
			var got []string
			for _, f := range ktraceRules(r, Input{Report: r}) {
				got = append(got, f.Code+":"+string(f.Severity))
				if strings.Contains(f.Title+f.Detail+f.Action, "{") || f.Detail == "" || f.Action == "" {
					t.Errorf("incomplete text: %+v", f)
				}
			}
			if s := strings.Join(got, " "); s != tc.want {
				t.Errorf("got %q, want %q", s, tc.want)
			}
		})
	}
}

// A normal tunnel looks exactly like a proxy: nothing may claim a forgery.
func TestKtraceTUNWordingClaimsNothing(t *testing.T) {
	for _, lang := range []i18n.Lang{i18n.LangEN, i18n.LangZH} {
		r := traced(handshake("tailscale0"))
		f := ktraceRules(r, Input{Report: r, Lang: lang})[0]
		for _, word := range []string{"fake", "forge", "locally", "伪造", "本机应答"} {
			if strings.Contains(f.Title+f.Detail+f.Action, word) {
				t.Errorf("%s: %q in %+v", lang, word, f)
			}
		}
	}
}

// On a fake-IP target the evidence goes into the finding that already exists.
func TestKtraceConfirmsLocalAnswer(t *testing.T) {
	r := traced(both(handshake("tun0"), func(r *model.Report, _ *model.KernelFlow) { r.Probes.TCP[0].LocalAgent = true }))
	if fs := ktraceRules(r, Input{Report: r}); len(fs) != 0 {
		t.Errorf("duplicate finding: %+v", fs)
	}
	with := tcpRules(r, Input{Report: r})[0]
	r.KernelTrace = nil
	without := tcpRules(r, Input{Report: r})[0]
	if !strings.HasPrefix(with.Detail, without.Detail) || !strings.Contains(with.Detail, "tun0") || strings.Contains(without.Detail, "tun0") {
		t.Errorf("with    %q\nwithout %q", with.Detail, without.Detail)
	}
}

func TestEveryReasonIsExplained(t *testing.T) {
	for _, lang := range []i18n.Lang{i18n.LangEN, i18n.LangZH} {
		for _, c := range ktrace.Reasons {
			if !i18n.Has(lang, i18n.KernelTraceReason(c)) || !i18n.Has(lang, i18n.KernelTraceHint(c)) {
				t.Errorf("%s: %s has no text", lang, c)
			}
		}
	}
}

func watched(flows ...model.KernelFlow) *model.Report {
	return &model.Report{Mode: "pid", Lang: "en", Process: &model.ProcessInfo{PIDs: []int{42}},
		KernelTrace: &model.KernelTrace{Status: ktrace.StatusOK, Features: ktrace.WantedFeatures(ktrace.ModeWatch), Flows: flows}}
}

func TestProcessRulesCountTheWatchWindow(t *testing.T) {
	conn := func(remote, outcome string) model.KernelFlow {
		return model.KernelFlow{Scope: ktrace.ModeWatch, LocalAddr: "10.0.0.2:4000", RemoteAddr: remote, Outcome: outcome}
	}
	r := watched(conn("198.18.0.7:443", ktrace.OutcomeClosed), conn("203.0.113.9:443", ktrace.OutcomeClosed),
		conn("203.0.113.10:443", ktrace.OutcomeTimeout), conn("203.0.113.10:443", ktrace.OutcomeTimeout),
		conn("[2001:db8::1]:443", ktrace.OutcomeAborted))
	got := codes(processRules(r))
	for _, c := range []string{"PROC_TRAFFIC_FAKEIP", "PROC_SPLIT_PATH", "PROC_CONN_FAILURES"} {
		if _, ok := got[c]; !ok {
			t.Errorf("%s is missing in %v", c, got)
		}
	}
	if _, ok := got["PROC_NO_SOCKETS"]; ok {
		t.Error("the process did have connections")
	}
	if d := got["PROC_CONN_FAILURES"].Detail; !strings.Contains(d, "2 of 5") || !strings.Contains(d, "203.0.113.10:443 timeout ×2") {
		t.Errorf("detail = %q", d)
	}
	if d := got["PROC_TRAFFIC_FAKEIP"].Detail; !strings.HasPrefix(d, "1/5 ") {
		t.Errorf("detail = %q", d)
	}

	// The loser of an IPv4/IPv6 race is not a failure.
	if got := codes(processRules(watched(conn("[2001:db8::1]:443", ktrace.OutcomeAborted)))); len(got) != 0 {
		t.Errorf("unexpected %v", got)
	}

	// A connection that closed from a state only an established one can be in
	// is not a failure either, however its own event was lost.
	if got := codes(processRules(watched(conn("203.0.113.9:443", ktrace.OutcomeClosed)))); len(got) != 0 {
		t.Errorf("unexpected %v", got)
	}
	if got := codes(processRules(watched(conn("203.0.113.9:443", ktrace.OutcomeUnknown)))); len(got) != 0 {
		t.Errorf("unexpected %v", got)
	}

	// A connection in both the snapshot and the window counts once.
	r = watched(conn("198.18.0.7:443", ktrace.OutcomeEstablished))
	r.Process.Sockets = []model.Socket{{LocalAddr: "10.0.0.2", LocalPort: 4000, RemoteAddr: "198.18.0.7", RemotePort: 443}}
	if d := codes(processRules(r))["PROC_TRAFFIC_FAKEIP"].Detail; !strings.HasPrefix(d, "1/1 ") {
		t.Errorf("detail = %q", d)
	}
}
