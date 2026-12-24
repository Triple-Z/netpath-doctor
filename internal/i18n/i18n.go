package i18n

import (
	"fmt"
	"regexp"
	"sort"
)

// MsgID is a strongly typed message key. Every user visible string lives behind
// one of these, in both catalogues.
type MsgID string

// Vars carries the named placeholder values for one message.
type Vars map[string]any

// placeholderRe matches a named placeholder such as `{port}`.
//
// The body is deliberately narrow (ASCII word characters only) so that literal
// braces inside a message — a JSON snippet, a Go format verb — are left alone.
var placeholderRe = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// T looks a message up in the catalogue for lang and substitutes the named
// placeholders.
//
// An unknown language falls back to Default. An ID missing from the requested
// catalogue falls back to English, and an ID missing everywhere degrades to the
// raw key so a typo is visible instead of silently blank.
func T(lang Lang, id MsgID, vars ...Vars) string {
	tpl, ok := catalog(lang)[id]
	if !ok {
		if tpl, ok = enCatalog[id]; !ok {
			return string(id)
		}
	}
	if len(vars) == 0 || vars[0] == nil {
		return tpl
	}
	return expand(tpl, vars[0])
}

// T is also available as a method, for call sites that carry a Lang around.
func (l Lang) T(id MsgID, vars ...Vars) string { return T(l, id, vars...) }

// expand replaces every `{name}` in tpl with the matching variable. The
// substitution is single-pass, so a value that happens to contain braces is
// never re-scanned. An unknown name is left as-is, which keeps a missing
// variable obvious instead of producing a silently truncated sentence.
func expand(tpl string, vars Vars) string {
	return placeholderRe.ReplaceAllStringFunc(tpl, func(match string) string {
		name := match[1 : len(match)-1]
		v, ok := vars[name]
		if !ok {
			return match
		}
		return formatValue(v)
	})
}

func formatValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case fmt.Stringer:
		return x.String()
	default:
		return fmt.Sprint(v)
	}
}

// catalog returns the message map for lang, falling back to Default.
func catalog(lang Lang) map[MsgID]string {
	switch OrDefault(lang) {
	case LangZH:
		return zhCatalog
	default:
		return enCatalog
	}
}

// Placeholders returns the sorted set of named placeholder names used by a
// template. Used by the parity tests.
func Placeholders(tpl string) []string {
	matches := placeholderRe.FindAllStringSubmatch(tpl, -1)
	seen := map[string]bool{}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		out = append(out, m[1])
	}
	sort.Strings(out)
	return out
}

// Has reports whether id exists in the catalogue for lang.
func Has(lang Lang, id MsgID) bool {
	_, ok := catalog(lang)[id]
	return ok
}

// Template returns the raw (unsubstituted) template for id.
func Template(lang Lang, id MsgID) (string, bool) {
	tpl, ok := catalog(lang)[id]
	return tpl, ok
}

// IDs returns the sorted set of message IDs defined by a catalogue.
func IDs(lang Lang) []MsgID {
	c := catalog(lang)
	out := make([]MsgID, 0, len(c))
	for id := range c {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ---------------------------------------------------------- finding messages

// FindingCodes lists every diagnosis rule code the engine can emit: the 59
// literal codes plus the 6 TLS_* / TLS_VIA_PROXY_* codes that
// diagnose.tlsOutcomeFindings generates dynamically.
var FindingCodes = []string{
	// env
	"ENV_PROXY_SET",
	"ENV_PROXY_NONE",
	"ENV_PROXY_ROOT_LISTENER",
	"ENV_PROXY_DEAD",
	"ENV_PROXY_FAKEIP",
	"ENV_PROXY_NO_LOCALHOST_BYPASS",
	"ENV_AND_SYSTEM_PROXY",
	// agents
	"AGENTS_RUNNING",
	"MULTI_AGENT",
	"EGRESS_OWNER",
	// dns
	"DNS_SKIPPED",
	"DNS_FAKEIP",
	"DNS_HIJACKED",
	"DNS_NO_REFERENCE",
	"DNS_UDP_INTERCEPTED",
	"DNS_DUALSTACK_SPLIT",
	// route
	"ROUTE_QUERY_FAILED",
	"ROUTE_CATCHALL_TUN",
	"ROUTE_GATEWAY_FAKEIP",
	"POLICY_ROUTING",
	"PORT_NONHTTP_ON_TUN",
	// tcp
	"TCP_DIRECT_BLOCKED_PROXY_OK",
	"TCP_FAIL",
	"TCP_ANSWERED_LOCALLY",
	"TCP_VIA_ENV_PROXY",
	// kernel trace (--ebpf)
	"KTRACE_LOCAL_DROP",
	"KTRACE_SYN_NO_REPLY",
	"KTRACE_RST_RECEIVED",
	"KTRACE_TUN_HANDLED",
	"KTRACE_ROUTE_MISMATCH",
	"KTRACE_DST_REWRITTEN",
	"KTRACE_UNAVAILABLE",
	// banner / l7
	"L7_BANNER_SKIPPED",
	"L7_BANNER_OK",
	"L7_SWALLOWED",
	"L7_BANNER_FAIL",
	// tls
	"TLS_VIA_PROXY_FAIL",
	"TLS_SKIPPED",
	"TLS_DIRECT_BLOCKED_PROXY_OK",
	"TLS_FAIL",
	"TLS_MITM",
	"TLS_OK",
	"TLS_UNVERIFIED",
	"TLS_VIA_PROXY_MITM",
	"TLS_VIA_PROXY_OK",
	"TLS_VIA_PROXY_UNVERIFIED",
	// http
	"HTTP_SKIPPED",
	"HTTP_DIRECT_BLOCKED_PROXY_OK",
	"HTTP_FAIL",
	"HTTP_AUTH_REQUIRED",
	"HTTP_5XX",
	"HTTP_4XX",
	"HTTP_OK",
	// streams
	"WS_OK",
	"WS_NOT_OFFERED",
	"WS_FAIL",
	"SSE_OK",
	"SSE_NOT_OFFERED",
	"SSE_FAIL",
	// process
	"PROC_INSPECT_FAILED",
	"PROC_NO_SOCKETS",
	"PROC_TRAFFIC_FAKEIP",
	"PROC_TRAFFIC_TAILSCALE",
	"PROC_SPLIT_PATH",
	"PROC_CONN_FAILURES",
}

// FindingTitle is the message ID of a rule's one-line title.
func FindingTitle(code string) MsgID { return MsgID("finding." + code + ".title") }

// FindingDetail is the message ID of a rule's explanation.
func FindingDetail(code string) MsgID { return MsgID("finding." + code + ".detail") }

// FindingAction is the message ID of a rule's suggested next step.
func FindingAction(code string) MsgID { return MsgID("finding." + code + ".action") }

// KernelTraceReason explains a reason code of the kernel trace.
func KernelTraceReason(code string) MsgID { return MsgID("ktrace.reason." + code) }

// KernelTraceHint is the suggested next step for a reason code.
func KernelTraceHint(code string) MsgID { return MsgID("ktrace.hint." + code) }

// KernelTraceOutcome names the outcome of a connection.
func KernelTraceOutcome(outcome string) MsgID { return MsgID("ktrace.outcome." + outcome) }
