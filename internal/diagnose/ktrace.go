package diagnose

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// dropHints are the drop reasons that say something about this machine's
// configuration, with the advice for each. The kernel also frees packets with a
// reason during normal operation, so every other reason stays in the JSON only.
var dropHints = map[string]i18n.MsgID{
	"NETFILTER_DROP":    i18n.MsgDropHintFirewall,
	"IP_RPFILTER":       i18n.MsgDropHintRPFilter,
	"TC_EGRESS":         i18n.MsgDropHintTC,
	"TC_INGRESS":        i18n.MsgDropHintTC,
	"BPF_CGROUP_EGRESS": i18n.MsgDropHintCgroup,
	"QDISC_DROP":        i18n.MsgDropHintQdisc,
	"NEIGH_FAILED":      i18n.MsgDropHintNeigh,
	"IP_OUTNOROUTES":    i18n.MsgDropHintRoute,
	"PKT_TOO_BIG":       i18n.MsgDropHintMTU,
}

// ktraceRules explains the TCP probes with what the kernel saw. The evidence
// adds to the result of a probe and never overrules it.
func ktraceRules(r *model.Report, in Input) []model.Finding {
	kt := r.KernelTrace
	if kt == nil {
		return nil
	}
	lang := in.lang()
	if kt.Status == ktrace.StatusUnavailable {
		vars := i18n.Vars{"reason": i18n.T(lang, i18n.KernelTraceReason(kt.ReasonCode)), "err": kt.Err}
		f := newFinding(lang, model.SevInfo, "KTRACE_UNAVAILABLE", "ktrace", vars)
		f.Detail = detail(lang, "KTRACE_UNAVAILABLE", vars)
		f.Action = i18n.T(lang, i18n.KernelTraceHint(kt.ReasonCode))
		return []model.Finding{f}
	}
	var fs []model.Finding
	seen := map[string]bool{}
	add := func(sev model.Severity, code string, vars i18n.Vars, detailID, actionID i18n.MsgID) {
		f := newFinding(lang, sev, code, "ktrace", vars)
		f.Detail = i18n.T(lang, detailID, vars)
		if actionID != "" {
			f.Action = i18n.T(lang, actionID, vars)
		}
		// A host name can lead to several sockets with the same story.
		if key := code + f.Detail; !seen[key] {
			seen[key] = true
			fs = append(fs, f)
		}
	}
	proxyOK := envProxyPathOK(r)
	for _, f := range kt.Flows {
		if f.Scope != ktrace.ModeProbe {
			continue
		}
		// Two connections claim these addresses: what was recorded for this
		// one may belong to the other, so nothing is concluded from it.
		if f.Ambiguous {
			continue
		}
		up := ktrace.Established(f)
		// Without a direct way out a failing direct probe is expected, and one
		// address of several may fail while the probe succeeds.
		harmless := up || probeOK(r, f.Mode) || (f.Mode == "direct" && proxyOK)
		level := func(s model.Severity) model.Severity {
			if harmless {
				return model.SevInfo
			}
			return s
		}
		vars := i18n.Vars{"mode": f.Mode, "remote": f.RemoteAddr, "egress": ifaceOr(lang, f.EgressIface),
			"reply": ifaceOr(lang, f.ReplyIface), "syn": f.SynSent}

		for _, d := range f.Drops {
			hint, ok := dropHints[d.Reason]
			if !ok {
				continue
			}
			vars["reason"], vars["n"], vars["iface"] = d.Reason, d.Count, ifaceOr(lang, d.Iface)
			id := i18n.FindingDetail("KTRACE_LOCAL_DROP")
			if d.Direction == ktrace.DirIngress {
				id += ".ingress"
			}
			add(level(model.SevCritical), "KTRACE_LOCAL_DROP", vars, id, hint)
		}
		if f.Reset == ktrace.ResetReceived && !up {
			add(level(model.SevWarn), "KTRACE_RST_RECEIVED", vars, i18n.FindingDetail("KTRACE_RST_RECEIVED"), "")
		}
		if !up && f.SynSent > 0 && !f.ReplySeen && !f.Ambiguous && f.Reset == "" && len(f.Drops) == 0 &&
			(f.Outcome == ktrace.OutcomeTimeout || f.Outcome == ktrace.OutcomeAborted) &&
			ktrace.CanProveAbsence(kt, ktrace.FeatureTCPState, ktrace.FeatureDropReason, ktrace.FeatureDevicePath) {
			add(level(model.SevWarn), "KTRACE_SYN_NO_REPLY", vars, i18n.FindingDetail("KTRACE_SYN_NO_REPLY"), "")
		}
		// A fake-IP target already has its own finding, which quotes this.
		if tunHandled(r, f) && !localAgent(r, f.Mode) {
			add(model.SevInfo, "KTRACE_TUN_HANDLED", vars, i18n.FindingDetail("KTRACE_TUN_HANDLED"), "")
		}
		if to := rewrittenTo(f); to != "" {
			vars["requested"], vars["actual"] = f.RequestedAddr, to
			add(model.SevInfo, "KTRACE_DST_REWRITTEN", vars, i18n.FindingDetail("KTRACE_DST_REWRITTEN"), "")
		} else if want := predictedIface(r, f); want != "" && f.EgressIface != "" && want != f.EgressIface {
			vars["predicted"] = want
			add(model.SevWarn, "KTRACE_ROUTE_MISMATCH", vars, i18n.FindingDetail("KTRACE_ROUTE_MISMATCH"), "")
		}
	}
	return fs
}

func ifaceOr(lang i18n.Lang, name string) string {
	if name == "" {
		return i18n.T(lang, i18n.MsgKtraceNoIface)
	}
	return name
}

func probeOK(r *model.Report, mode string) bool {
	for _, t := range r.Probes.TCP {
		if t.Mode == mode && t.OK {
			return true
		}
	}
	return false
}

func localAgent(r *model.Report, mode string) bool {
	for _, t := range r.Probes.TCP {
		if t.Mode == mode && t.LocalAgent {
			return true
		}
	}
	return false
}

// tunHandled reports that both halves of a completed handshake went through
// one TUN device. That is also what an ordinary tunnel looks like, so it only
// ever means "a program behind the TUN handles this".
func tunHandled(r *model.Report, f model.KernelFlow) bool {
	if !ktrace.Established(f) || f.EgressIface == "" || f.EgressIface != f.ReplyIface {
		return false
	}
	for _, i := range r.Interfaces {
		if i.Name == f.EgressIface {
			return i.Kind == "tun" || i.Kind == "tun-fakeip" || i.Kind == "tailscale"
		}
	}
	return false
}

// tunEvidence returns the flow that proves TUN handling for a probe, or nil.
func tunEvidence(r *model.Report, mode string) *model.KernelFlow {
	if r.KernelTrace == nil {
		return nil
	}
	for i, f := range r.KernelTrace.Flows {
		if f.Mode == mode && !f.Ambiguous && tunHandled(r, f) {
			return &r.KernelTrace.Flows[i]
		}
	}
	return nil
}

// rewrittenTo returns where a connection really went when that is not what the
// probe dialled: a cgroup program changes the socket, NAT the packet.
func rewrittenTo(f model.KernelFlow) string {
	want, err := netip.ParseAddrPort(f.RequestedAddr)
	if err != nil {
		return ""
	}
	for _, s := range []string{f.WireAddr, f.RemoteAddr} {
		got, err := netip.ParseAddrPort(s)
		if err == nil && got != netip.AddrPortFrom(want.Addr().Unmap().WithZone(""), want.Port()) {
			return s
		}
	}
	return ""
}

func predictedIface(r *model.Report, f model.KernelFlow) string {
	ap, err := netip.ParseAddrPort(f.RequestedAddr)
	if err != nil {
		return ""
	}
	for _, rt := range r.Routes {
		if ip, err := netip.ParseAddr(rt.Queried); err == nil && ip.Unmap() == ap.Addr().Unmap() {
			return rt.Interface
		}
	}
	return ""
}

// maxFailureTargets bounds the list inside PROC_CONN_FAILURES.
const maxFailureTargets = 5

// connFailures summarises the connections of the watch window that never came
// up, grouped by destination.
func connFailures(lang i18n.Lang, flows []model.KernelFlow) []model.Finding {
	type key struct{ addr, outcome string }
	count := map[key]int{}
	var order []key
	total, failed := 0, 0
	for _, f := range flows {
		total++
		if !ktrace.Failed(f) {
			continue
		}
		failed++
		k := key{f.RemoteAddr, f.Outcome}
		if count[k] == 0 {
			order = append(order, k)
		}
		count[k]++
	}
	if failed == 0 {
		return nil
	}
	sort.SliceStable(order, func(i, j int) bool { return count[order[i]] > count[order[j]] })
	var list []string
	for i, k := range order {
		if i == maxFailureTargets {
			list = append(list, "…")
			break
		}
		list = append(list, k.addr+" "+i18n.T(lang, i18n.KernelTraceOutcome(k.outcome))+" ×"+strconv.Itoa(count[k]))
	}
	vars := i18n.Vars{"failed": failed, "total": total, "list": strings.Join(list, i18n.T(lang, i18n.MsgListSep))}
	f := newFinding(lang, model.SevWarn, "PROC_CONN_FAILURES", "process", vars)
	f.Detail = detail(lang, "PROC_CONN_FAILURES", vars)
	return []model.Finding{f}
}
