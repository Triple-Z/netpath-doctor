package render

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// maxFlowLines keeps a busy process from flooding the terminal.
const maxFlowLines = 30

// ktraceSection renders what the eBPF helper saw. It yields nothing without
// --ebpf, so the default output and its numbering stay as they were.
func ktraceSection(r *model.Report, lang i18n.Lang) []Section {
	kt := r.KernelTrace
	if kt == nil {
		return nil
	}
	s := Section{Title: i18n.T(lang, i18n.MsgSectionKtrace)}
	reason := func(id i18n.MsgID, level Level) {
		s.Items = append(s.Items, Item{
			Text:  i18n.T(lang, id, i18n.Vars{"reason": i18n.T(lang, i18n.KernelTraceReason(kt.ReasonCode))}),
			Level: level, Note: kt.Err,
		})
	}
	if kt.Status == ktrace.StatusUnavailable {
		reason(i18n.MsgKtraceOff, LDim)
		return []Section{s}
	}
	if kt.Status == ktrace.StatusPartial {
		reason(i18n.MsgKtracePartial, LWarn)
	}
	if kt.LostEvents > 0 {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgKtraceLost, i18n.Vars{"n": kt.LostEvents}), Level: LWarn})
	}
	if kt.UnparsedPackets > 0 {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgKtraceUnparsed, i18n.Vars{"n": kt.UnparsedPackets}), Level: LWarn})
	}
	watch := r.Mode != "target"
	if len(kt.Flows) == 0 {
		id := i18n.MsgKtraceNoFlowsMaybe
		if ktrace.CanProveAbsence(kt, ktrace.FeatureTCPState) {
			id = i18n.MsgKtraceNoFlows
		}
		s.Items = append(s.Items, Item{Text: i18n.T(lang, id), Level: LDim})
	} else if watch {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgKtraceWatch, i18n.Vars{
			"n": len(kt.Flows), "ms": strconv.FormatFloat(kt.WindowMs, 'f', 0, 64)}), Level: LInfo})
	}
	// Failures first: they are what somebody is looking for.
	var lines, rest []model.KernelFlow
	for _, f := range kt.Flows {
		if ktrace.Failed(f) {
			lines = append(lines, f)
		} else {
			rest = append(rest, f)
		}
	}
	lines = append(lines, rest...)
	for i, f := range lines {
		if i == maxFlowLines {
			s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgKtraceMore, i18n.Vars{"n": len(lines) - i}), Level: LDim})
			break
		}
		s.Items = append(s.Items, flowItem(kt, f, lang))
	}
	if watch {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgKtraceLimits), Level: LDim})
	}
	return []Section{s}
}

func flowItem(kt *model.KernelTrace, f model.KernelFlow, lang i18n.Lang) Item {
	who := f.Mode
	if who == "" {
		who = fmt.Sprintf("%s(%d)", f.Command, f.PID)
	}
	to := f.RemoteAddr
	if f.WireAddr != "" {
		to += " ⇒ " + f.WireAddr
	}
	it := Item{
		Text: fmt.Sprintf("%s  %s → %s  [%s]", who, f.LocalAddr, to, i18n.T(lang, i18n.KernelTraceOutcome(f.Outcome))),
		Note: fmt.Sprintf("%.1fms", f.DurationMs), Level: LInfo,
	}
	if ktrace.Failed(f) {
		it.Prefix, it.Level = "✗", LWarn
	}
	var facts []string
	add := func(id i18n.MsgID, vars i18n.Vars) { facts = append(facts, i18n.T(lang, id, vars)) }
	if f.Ambiguous {
		// What was recorded may belong to the connection that claims the same
		// addresses, so none of it is shown as a fact.
		add(i18n.MsgKtraceAmbiguous, nil)
	} else {
		switch {
		case f.SynSent > 0:
			add(i18n.MsgKtraceSYN, i18n.Vars{"n": f.SynSent, "iface": f.EgressIface})
		case f.Scope == ktrace.ModeProbe && ktrace.CanProveAbsence(kt, ktrace.FeatureDevicePath):
			add(i18n.MsgKtraceNoSYN, nil)
		}
		switch {
		case f.Reset == ktrace.ResetReceived:
			add(i18n.MsgKtraceRST, i18n.Vars{"iface": replyIface(lang, f)})
		case f.ReplySeen:
			add(i18n.MsgKtraceReply, i18n.Vars{"iface": replyIface(lang, f)})
		}
		if f.Retransmits > 0 {
			add(i18n.MsgKtraceRetrans, i18n.Vars{"n": f.Retransmits})
		}
		for _, d := range f.Drops {
			add(i18n.MsgKtraceDrop, i18n.Vars{"n": d.Count, "reason": d.Reason})
		}
	}
	if !f.SameNetNS {
		add(i18n.MsgKtraceOtherNetNS, nil)
	}
	if len(facts) > 0 {
		it.Note += "  " + strings.Join(facts, i18n.T(lang, i18n.MsgListSep))
	}
	return it
}

// replyIface names the device an answer arrived on. When that device is gone,
// its index is all that is left.
func replyIface(lang i18n.Lang, f model.KernelFlow) string {
	switch {
	case f.ReplyIface != "":
		return f.ReplyIface
	case f.ReplyIfIndex != 0:
		return i18n.T(lang, i18n.MsgKtraceIfaceIndex, i18n.Vars{"n": f.ReplyIfIndex})
	}
	return i18n.T(lang, i18n.MsgKtraceNoIface)
}
