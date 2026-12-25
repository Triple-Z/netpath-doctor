// Package diagnose turns a collected Report into actionable findings. Every
// rule is a pure function of the report, so the whole rule engine is unit
// testable without touching the network.
//
// Every user visible string comes from internal/i18n, keyed by the finding
// code, so the same rule set renders in English or Chinese without a single
// hard-coded sentence left behind.
package diagnose

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

// Attribution says which daemon we believe owns an interface.
type Attribution struct {
	Owner      string `json:"owner"`
	Kind       string `json:"kind"`
	PID        int    `json:"pid,omitempty"`
	Confidence string `json:"confidence"` // high | medium | low
	Basis      string `json:"basis"`
	// Evidence says how the ownership was established: EvidenceHeuristic
	// (address / route / process-list inference) or EvidenceProcFDInfo (the
	// kernel itself named the interface in /proc/<pid>/fdinfo).
	Evidence string `json:"evidence,omitempty"`
}

// Ownership evidence kinds.
const (
	EvidenceHeuristic  = "heuristic"
	EvidenceProcFDInfo = "proc-fdinfo"
)

// TUNHolder is the deterministic evidence that a process owns a TUN device:
// /proc/<pid>/fdinfo reported the interface name for one of its descriptors.
//
// diagnose deliberately does not import internal/platform (that would create an
// import cycle through the CLI), so the collector result is handed over in this
// mirrored shape.
type TUNHolder struct {
	PID    int
	Comm   string
	Source string
}

// tunAgentKinds are the daemon kinds that create fake-IP capable TUN devices.
var tunAgentKinds = map[string]bool{
	"clash": true, "mihomo": true, "surge": true, "sing-box": true,
	"shadowrocket": true, "quantumult": true, "loon": true, "stash": true,
	"xray": true, "v2ray": true,
}

// langOf resolves the output language of a report. An empty Report.Lang means
// "the caller never decided", which falls back to the built-in default (en).
func langOf(r *model.Report) i18n.Lang {
	if r == nil {
		return i18n.Default
	}
	return i18n.OrDefault(i18n.Lang(r.Lang))
}

// newFinding builds a finding whose title and action come from the catalogue.
// The caller fills Detail in — some rules format it, others pass a probe error
// through verbatim.
func newFinding(lang i18n.Lang, sev model.Severity, code, layer string, vars i18n.Vars) model.Finding {
	f := model.Finding{
		Severity: sev,
		Code:     code,
		Layer:    layer,
		Title:    i18n.T(lang, i18n.FindingTitle(code), vars),
	}
	if i18n.Has(lang, i18n.FindingAction(code)) {
		f.Action = i18n.T(lang, i18n.FindingAction(code), vars)
	}
	return f
}

// detail renders the catalogue detail for a code, or "" when the rule passes a
// raw probe error through instead.
func detail(lang i18n.Lang, code string, vars i18n.Vars) string {
	if !i18n.Has(lang, i18n.FindingDetail(code)) {
		return ""
	}
	return i18n.T(lang, i18n.FindingDetail(code), vars)
}

// AttributeInterface works out which running daemon owns an interface.
//
// macOS gives no reliable utun owner, so this combines interface addressing
// (fake-IP / CGNAT / WireGuard), route shape and the process list.
func AttributeInterface(lang i18n.Lang, iface *model.Interface, route *model.Route, agents []model.Agent, services []string) Attribution {
	return AttributeInterfaceWithHolder(lang, iface, route, agents, services, nil)
}

// AttributeInterfaceWithHolder is AttributeInterface plus the kernel evidence
// that a process really holds the interface.
//
// A non-nil holder wins over every heuristic: the kernel named the device in
// /proc/<pid>/fdinfo, so the ownership is a fact and the confidence is high.
// A nil holder means the evidence could not be read (another user's process, a
// platform without it) and the result is exactly the heuristic one — never an
// error, never a guess dressed up as a fact.
func AttributeInterfaceWithHolder(lang i18n.Lang, iface *model.Interface, route *model.Route, agents []model.Agent, services []string, holder *TUNHolder) Attribution {
	lang = i18n.OrDefault(lang)
	if iface == nil {
		return Attribution{
			Owner:      i18n.T(lang, i18n.MsgAttrOwnerUnknown),
			Confidence: "low",
			Basis:      i18n.T(lang, i18n.MsgAttrBasisNoIface),
			Evidence:   EvidenceHeuristic,
		}
	}
	switch iface.Kind {
	case "loopback":
		return Attribution{
			Owner:      i18n.T(lang, i18n.MsgAttrOwnerLoopback),
			Kind:       "loopback",
			Confidence: "high",
			Basis:      iface.Name,
			Evidence:   EvidenceHeuristic,
		}
	case "physical", "wireless-adhoc":
		return Attribution{
			Owner:      i18n.T(lang, i18n.MsgAttrOwnerPhysical),
			Kind:       "physical",
			Confidence: "high",
			Basis:      iface.Name,
			Evidence:   EvidenceHeuristic,
		}
	}

	if holder != nil && holder.PID > 0 {
		return holderAttribution(lang, iface, agents, holder)
	}

	wantsKind := ""
	switch {
	case iface.Kind == "tailscale" || hasCGNATAddr(iface) || hasTailscaleV6(iface):
		wantsKind = "tailscale"
	case iface.Kind == "wireguard":
		wantsKind = "wireguard"
	case iface.Kind == "tun-fakeip" || hasFakeIPAddr(iface):
		wantsKind = "fakeip-tun"
	case iface.Kind == "tun":
		wantsKind = "tun"
	}

	if wantsKind == "" {
		return Attribution{
			Owner:      i18n.T(lang, i18n.MsgAttrOwnerUnknown),
			Kind:       iface.Kind,
			Confidence: "low",
			Basis:      i18n.T(lang, i18n.MsgAttrBasisNoInfer),
			Evidence:   EvidenceHeuristic,
		}
	}

	var candidates []model.Agent
	switch wantsKind {
	case "tailscale":
		for _, a := range agents {
			if a.Kind == "tailscale" {
				candidates = append(candidates, a)
			}
		}
	case "wireguard":
		for _, a := range agents {
			if a.Kind == "wireguard" || a.Kind == "openvpn" {
				candidates = append(candidates, a)
			}
		}
	case "fakeip-tun", "tun":
		for _, a := range agents {
			if tunAgentKinds[a.Kind] {
				candidates = append(candidates, a)
			}
		}
	}

	// Prefer the core daemon over its UI/helper parent.
	sort.SliceStable(candidates, func(i, j int) bool {
		return agentRank(candidates[i]) < agentRank(candidates[j])
	})

	basis := basisFor(lang, iface, route, wantsKind, services)
	if len(candidates) == 0 {
		return Attribution{
			Owner:      i18n.T(lang, i18n.MsgAttrOwnerNoDaemon),
			Kind:       wantsKind,
			Confidence: "low",
			Basis:      basis,
			Evidence:   EvidenceHeuristic,
		}
	}
	best := candidates[0]
	conf := "medium"
	if len(candidates) == 1 {
		conf = "high"
	}
	return Attribution{
		Owner:      best.Name,
		Kind:       best.Kind,
		PID:        best.PID,
		Confidence: conf,
		Basis:      basis,
		Evidence:   EvidenceHeuristic,
	}
}

// holderAttribution turns kernel evidence into an attribution. The process that
// holds the descriptor is the owner; when it also happens to be a daemon we
// already recognise, its product name and kind are used so the report stays
// consistent with the process list.
func holderAttribution(lang i18n.Lang, iface *model.Interface, agents []model.Agent, holder *TUNHolder) Attribution {
	owner := strings.TrimSpace(holder.Comm)
	kind := iface.Kind
	for _, a := range agents {
		if a.PID != holder.PID {
			continue
		}
		if a.Name != "" {
			owner = a.Name
		}
		if a.Kind != "" {
			kind = a.Kind
		}
		break
	}
	if owner == "" {
		owner = i18n.T(lang, i18n.MsgAttrOwnerUnknown)
	}
	return Attribution{
		Owner:      owner,
		Kind:       kind,
		PID:        holder.PID,
		Confidence: "high",
		Basis: i18n.T(lang, i18n.MsgAttrBasisFDInfo, i18n.Vars{
			"source": holder.Source, "name": iface.Name,
			"pid": holder.PID, "comm": holder.Comm,
		}),
		Evidence: EvidenceProcFDInfo,
	}
}

func agentRank(a model.Agent) int {
	switch {
	case strings.Contains(a.Path, "cores/") || strings.Contains(a.Args, " -f "):
		return 0
	case a.Kind == "mihomo" || a.Kind == "clash" || a.Kind == "sing-box":
		return 1
	default:
		return 2
	}
}

func basisFor(lang i18n.Lang, iface *model.Interface, route *model.Route, wants string, services []string) string {
	var parts []string
	parts = append(parts, i18n.T(lang, i18n.MsgAttrBasisIface, i18n.Vars{"name": iface.Name, "kind": iface.Kind}))
	if len(iface.IPv4) > 0 {
		parts = append(parts, "addr="+strings.Join(iface.IPv4, ","))
	}
	if route != nil && route.Gateway != "" {
		parts = append(parts, "gateway="+route.Gateway)
	}
	if wants == "fakeip-tun" {
		parts = append(parts, i18n.T(lang, i18n.MsgAttrBasisFakeIP))
	}
	for _, s := range services {
		lower := strings.ToLower(s)
		if wants == "tailscale" && strings.Contains(lower, "tailscale") {
			parts = append(parts, i18n.T(lang, i18n.MsgAttrBasisSvcTails))
		}
		if wants == "fakeip-tun" && (strings.Contains(lower, "shadowrocket") || strings.Contains(lower, "clash") || strings.Contains(lower, "surge")) {
			parts = append(parts, i18n.T(lang, i18n.MsgAttrBasisSvcOther, i18n.Vars{"service": s}))
		}
	}
	return strings.Join(parts, i18n.T(lang, i18n.MsgAttrBasisSep))
}

func hasCGNATAddr(iface *model.Interface) bool {
	for _, a := range iface.IPv4 {
		ip := stripPrefix(a)
		if netparse.ClassifyString(ip).Category == netparse.CatCGNAT {
			return true
		}
	}
	return false
}

func hasTailscaleV6(iface *model.Interface) bool {
	for _, a := range iface.IPv6 {
		if strings.HasPrefix(strings.ToLower(a), "fd7a:115c:a1e0:") {
			return true
		}
	}
	return false
}

func hasFakeIPAddr(iface *model.Interface) bool {
	for _, a := range iface.IPv4 {
		if netparse.IsFakeIPString(stripPrefix(a)) {
			return true
		}
	}
	return false
}

func stripPrefix(a string) string {
	if i := strings.Index(a, "/"); i >= 0 {
		return a[:i]
	}
	return a
}

// Input bundles everything the rule engine needs beyond the report itself.
type Input struct {
	Report         *model.Report
	Attribution    Attribution
	RouteTable     []RouteTableRow
	ProxyPorts     []int
	ProxyReachable map[int]bool
	Services       []string
	EnableWS       bool
	EnableSSE      bool
	TLSExpected    bool
	// Lang overrides Report.Lang. Empty means "use the report's language".
	Lang i18n.Lang
}

// lang resolves the language for one rule-engine invocation.
func (in Input) lang() i18n.Lang {
	if in.Lang != "" {
		return i18n.OrDefault(in.Lang)
	}
	return langOf(in.Report)
}

// RouteTableRow mirrors platform.RouteTableEntry without importing platform
// (which would create an import cycle with the CLI in tests).
type RouteTableRow struct {
	Destination string
	Gateway     string
	Interface   string
	PrefixLen   int
	CatchAll    bool
}

// Analyze produces the finding list and the one-line verdict.
func Analyze(in Input) ([]model.Finding, string) {
	r := in.Report
	lang := in.lang()
	var fs []model.Finding

	fs = append(fs, envRules(r, in)...)
	fs = append(fs, agentRules(r, in)...)
	fs = append(fs, dnsRules(r)...)
	fs = append(fs, routeRules(r, in)...)
	fs = append(fs, policyRules(r)...)
	fs = append(fs, portRules(r)...)
	fs = append(fs, tcpRules(r, in)...)
	fs = append(fs, ktraceRules(r, in)...)
	fs = append(fs, bannerRules(r)...)
	fs = append(fs, tlsRules(r, in)...)
	fs = append(fs, httpRules(r)...)
	fs = append(fs, streamRules(r, in)...)
	fs = append(fs, processRules(r)...)

	sort.SliceStable(fs, func(i, j int) bool { return sevRank(fs[i].Severity) < sevRank(fs[j].Severity) })
	return fs, verdict(fs, r, lang)
}

func sevRank(s model.Severity) int {
	switch s {
	case model.SevCritical:
		return 0
	case model.SevWarn:
		return 1
	case model.SevInfo:
		return 2
	default:
		return 3
	}
}

func verdict(fs []model.Finding, r *model.Report, lang i18n.Lang) string {
	var crit, warn []string
	for _, f := range fs {
		switch f.Severity {
		case model.SevCritical:
			crit = append(crit, f.Code)
		case model.SevWarn:
			warn = append(warn, f.Code)
		}
	}
	switch {
	case len(crit) > 0:
		return i18n.T(lang, i18n.MsgVerdictCrit, i18n.Vars{"n": len(crit), "codes": strings.Join(crit, ", ")})
	case len(warn) > 0:
		return i18n.T(lang, i18n.MsgVerdictWarn, i18n.Vars{"n": len(warn), "codes": strings.Join(warn, ", ")})
	default:
		return i18n.T(lang, i18n.MsgVerdictOK)
	}
}

// ---------------------------------------------------------------- env rules

func envRules(r *model.Report, in Input) []model.Finding {
	lang := in.lang()
	var fs []model.Finding
	env := r.Env

	if env.Any() {
		f := newFinding(lang, model.SevInfo, "ENV_PROXY_SET", "env", i18n.Vars{
			"http": env.HTTPProxy, "https": env.HTTPSProxy,
			"all": env.AllProxy, "noproxy": env.NoProxy,
			"keys": strings.Join(env.SetKeys, ","),
		})
		f.Detail = detail(lang, "ENV_PROXY_SET", i18n.Vars{
			"http": env.HTTPProxy, "https": env.HTTPSProxy,
			"all": env.AllProxy, "noproxy": env.NoProxy,
			"keys": strings.Join(env.SetKeys, ","),
		})
		fs = append(fs, f)
	} else {
		f := newFinding(lang, model.SevOK, "ENV_PROXY_NONE", "env", nil)
		f.Detail = detail(lang, "ENV_PROXY_NONE", nil)
		fs = append(fs, f)
	}

	// Proxy reachability and fake-IP of the proxy endpoint itself.
	for _, raw := range []string{env.HTTPProxy, env.HTTPSProxy, env.AllProxy} {
		if raw == "" {
			continue
		}
		host, port := netparse.ProxyHostPort(raw)
		if host == "" {
			continue
		}
		vars := i18n.Vars{"raw": raw, "host": host, "port": port}
		if netparse.IsLoopbackHost(host) {
			if isListening(r, host, port) {
				continue
			}
			if in.ProxyReachable != nil && in.ProxyReachable[port] {
				// A root-owned listener (Surge / Clash Verge Service Mode) is
				// invisible to a non-root `lsof`, but the port really is open:
				// calling that "dead" was the single most common false positive.
				f := newFinding(lang, model.SevInfo, "ENV_PROXY_ROOT_LISTENER", "env", vars)
				f.Detail = detail(lang, "ENV_PROXY_ROOT_LISTENER", vars)
				fs = append(fs, f)
				continue
			}
			f := newFinding(lang, model.SevCritical, "ENV_PROXY_DEAD", "env", vars)
			f.Detail = detail(lang, "ENV_PROXY_DEAD", vars)
			fs = append(fs, f)
		} else if netparse.IsFakeIPString(host) {
			f := newFinding(lang, model.SevCritical, "ENV_PROXY_FAKEIP", "env", vars)
			f.Detail = detail(lang, "ENV_PROXY_FAKEIP", vars)
			fs = append(fs, f)
		}
	}

	if env.Any() && !netparse.NoProxyMatches(env.NoProxy, "localhost") {
		vars := i18n.Vars{"noproxy": env.NoProxy}
		f := newFinding(lang, model.SevWarn, "ENV_PROXY_NO_LOCALHOST_BYPASS", "env", vars)
		f.Detail = detail(lang, "ENV_PROXY_NO_LOCALHOST_BYPASS", vars)
		fs = append(fs, f)
	}

	if r.SysProxy != nil && r.SysProxy.Any() && env.Any() {
		vars := i18n.Vars{
			"http": r.SysProxy.HTTPAddr, "https": r.SysProxy.HTTPSAddr,
			"socks": r.SysProxy.SOCKSAddr, "keys": strings.Join(env.SetKeys, ","),
		}
		f := newFinding(lang, model.SevWarn, "ENV_AND_SYSTEM_PROXY", "env", vars)
		f.Detail = detail(lang, "ENV_AND_SYSTEM_PROXY", vars)
		fs = append(fs, f)
	}
	return fs
}

func isListening(r *model.Report, host string, port int) bool {
	for _, l := range r.Listeners {
		if l.Port != port {
			continue
		}
		if l.Addr == "" || l.Addr == "*" || l.Addr == "0.0.0.0" || l.Addr == "::" {
			return true
		}
		if netparse.IsLoopbackHost(l.Addr) && netparse.IsLoopbackHost(host) {
			return true
		}
		if l.Addr == host {
			return true
		}
	}
	return false
}

// -------------------------------------------------------------- agent rules

func agentRules(r *model.Report, in Input) []model.Finding {
	lang := in.lang()
	var fs []model.Finding
	if len(r.Agents) == 0 {
		return fs
	}
	kinds := map[string][]string{}
	for _, a := range r.Agents {
		kinds[a.Kind] = append(kinds[a.Kind], a.Name+" (pid "+strconv.Itoa(a.PID)+")")
	}
	var names []string
	for k := range kinds {
		names = append(names, k)
	}
	sort.Strings(names)
	var parts []string
	for _, k := range names {
		parts = append(parts, k+": "+strings.Join(dedupe(kinds[k]), ", "))
	}
	sep := i18n.T(lang, i18n.MsgListSep)
	f := newFinding(lang, model.SevInfo, "AGENTS_RUNNING", "agents", i18n.Vars{"agents": strings.Join(parts, sep)})
	f.Detail = detail(lang, "AGENTS_RUNNING", i18n.Vars{"agents": strings.Join(parts, sep)})
	fs = append(fs, f)

	if len(kinds) > 1 {
		vars := i18n.Vars{"n": len(kinds), "kinds": strings.Join(names, ", ")}
		f := newFinding(lang, model.SevWarn, "MULTI_AGENT", "agents", vars)
		f.Detail = detail(lang, "MULTI_AGENT", vars)
		fs = append(fs, f)
	}

	if in.Attribution.Owner != "" && in.Attribution.Confidence != "low" && in.Attribution.Kind != "physical" && in.Attribution.Kind != "loopback" {
		vars := i18n.Vars{
			"iface": egressName(r, lang), "owner": in.Attribution.Owner,
			"pid": in.Attribution.PID, "confidence": in.Attribution.Confidence,
			"basis": in.Attribution.Basis,
		}
		f := newFinding(lang, model.SevInfo, "EGRESS_OWNER", "route", vars)
		f.Detail = detail(lang, "EGRESS_OWNER", vars)
		fs = append(fs, f)
	}
	return fs
}

func egressName(r *model.Report, lang i18n.Lang) string {
	if len(r.Routes) > 0 && r.Routes[0].Interface != "" {
		return r.Routes[0].Interface
	}
	return i18n.T(lang, i18n.MsgEgressDefault)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

type l7State int

const (
	l7Unprobed l7State = iota
	l7Healthy
	l7Failed
)

func classifyL7(r *model.Report) l7State {
	if r.Probes.Banner.Attempted && r.Probes.Banner.OK {
		return l7Healthy
	}
	if r.Probes.TLS.Attempted && r.Probes.TLS.OK {
		return l7Healthy
	}
	for _, h := range r.Probes.HTTP {
		if h.OK {
			return l7Healthy
		}
	}
	if r.Probes.WS.Attempted && (r.Probes.WS.OK || r.Probes.WS.Status > 0) {
		return l7Healthy
	}
	if r.Probes.SSE.Attempted && (r.Probes.SSE.OK || r.Probes.SSE.Status > 0) {
		return l7Healthy
	}

	for _, t := range r.Probes.TCP {
		if !t.OK {
			return l7Failed
		}
	}
	if r.Probes.Banner.Attempted || r.Probes.TLS.Attempted || len(r.Probes.HTTP) > 0 {
		return l7Failed
	}
	if r.Probes.WS.Attempted || r.Probes.SSE.Attempted {
		return l7Failed
	}
	return l7Unprobed
}

// pathHealthy reports whether the application layer actually came up, which is
// what separates "fake-ip is working as designed" from "fake-ip broke us".
func pathHealthy(r *model.Report) bool {
	return classifyL7(r) == l7Healthy
}

// ---------------------------------------------------------------- dns rules

func dnsRules(r *model.Report) []model.Finding {
	lang := langOf(r)
	var fs []model.Finding
	d := r.DNS
	if d.Skipped {
		f := newFinding(lang, model.SevInfo, "DNS_SKIPPED", "dns", nil)
		f.Detail = d.SkippedReason
		fs = append(fs, f)
		return fs
	}

	// fake-ip is the *normal* operating mode of a TUN proxy, so it is only a
	// blocking problem when a probe actually ran and failed (never merely
	// because application-layer probing was skipped/unapplicable).
	state := classifyL7(r)

	if d.FakeIP {
		sev := model.SevWarn
		actionID := i18n.FindingAction("DNS_FAKEIP")
		det := i18n.T(lang, i18n.FindingDetail("DNS_FAKEIP"), i18n.Vars{
			"host": d.Host, "ips": strings.Join(d.SystemIPs, ", "), "reason": d.FakeIPReason,
		})
		switch state {
		case l7Healthy:
			det += i18n.T(lang, i18n.MsgDNSFakeIPHealthy)
		case l7Failed:
			if d.Hijacked {
				sev = model.SevCritical
				actionID = i18n.MsgDNSFakeIPActCrit
			}
		case l7Unprobed:
			det += i18n.T(lang, i18n.MsgDNSFakeIPUnprobed)
			actionID = i18n.MsgDNSFakeIPActUnpr
		}
		f := model.Finding{
			Severity: sev,
			Code:     "DNS_FAKEIP",
			Layer:    "dns",
			Title:    i18n.T(lang, i18n.FindingTitle("DNS_FAKEIP")),
			Detail:   det,
			Action:   i18n.T(lang, actionID),
		}
		fs = append(fs, f)
	}
	if d.Hijacked {
		sev := model.SevWarn
		det := d.HijackReason
		switch state {
		case l7Healthy:
			det += i18n.T(lang, i18n.MsgDNSHijackHealthy)
		case l7Failed:
			sev = model.SevCritical
		case l7Unprobed:
			if d.FakeIP {
				det += i18n.T(lang, i18n.MsgDNSHijackUnprobed)
			} else {
				sev = model.SevCritical
			}
		}
		f := newFinding(lang, sev, "DNS_HIJACKED", "dns", nil)
		f.Detail = det
		fs = append(fs, f)
	}
	if len(d.ReferenceIPs) == 0 && !d.Skipped {
		f := newFinding(lang, model.SevInfo, "DNS_NO_REFERENCE", "dns", nil)
		f.Detail = detail(lang, "DNS_NO_REFERENCE", nil)
		fs = append(fs, f)
	}

	// The raw UDP path tells us whether the hijack is in the resolver config or
	// in the network path.
	var udpFake, udpTotal int
	for _, s := range d.Sources {
		if s.Kind != "udp" {
			continue
		}
		udpTotal++
		if _, reason := netparse.AnyFakeIP(s.IPs); reason != "" {
			udpFake++
		}
	}
	if udpTotal > 0 && udpFake == udpTotal && !d.FakeIP {
		vars := i18n.Vars{"n": udpTotal}
		f := newFinding(lang, model.SevWarn, "DNS_UDP_INTERCEPTED", "dns", vars)
		f.Detail = detail(lang, "DNS_UDP_INTERCEPTED", vars)
		fs = append(fs, f)
	}

	// A fake-IPv4 answer next to a real public IPv6 answer is the classic
	// dual-stack split: an IPv6-preferring client bypasses the fake-IP TUN
	// entirely and connects to the real server directly.
	var fakeV4, realV6 []string
	for _, s := range d.SystemIPs {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			if netparse.IsFakeIPString(s) {
				fakeV4 = append(fakeV4, s)
			}
			continue
		}
		if netparse.ClassifyString(s).Category == netparse.CatPublic {
			realV6 = append(realV6, s)
		}
	}
	if len(fakeV4) > 0 && len(realV6) > 0 {
		vars := i18n.Vars{
			"host": d.Host,
			"fake": strings.Join(fakeV4, ", "),
			"real": strings.Join(realV6, ", "),
		}
		f := newFinding(lang, model.SevWarn, "DNS_DUALSTACK_SPLIT", "dns", vars)
		f.Detail = detail(lang, "DNS_DUALSTACK_SPLIT", vars)
		fs = append(fs, f)
	}
	return fs
}

// -------------------------------------------------------------- route rules

func routeRules(r *model.Report, in Input) []model.Finding {
	lang := in.lang()
	var fs []model.Finding
	if len(r.Routes) == 0 {
		return fs
	}
	rt := r.Routes[0]
	if rt.Err != "" {
		f := newFinding(lang, model.SevWarn, "ROUTE_QUERY_FAILED", "route", nil)
		f.Detail = rt.Err
		fs = append(fs, f)
		return fs
	}

	var catchAll []RouteTableRow
	for _, row := range in.RouteTable {
		if row.CatchAll {
			catchAll = append(catchAll, row)
		}
	}
	if len(catchAll) > 0 {
		ifaces := map[string]bool{}
		maxPrefix := 32
		for _, row := range catchAll {
			ifaces[row.Interface] = true
			if row.PrefixLen >= 0 && row.PrefixLen < maxPrefix {
				maxPrefix = row.PrefixLen
			}
		}
		var names []string
		for k := range ifaces {
			names = append(names, k)
		}
		sort.Strings(names)
		hit := rt.Destination
		if rt.Mask != "" && netparse.PrefixLen(rt.Mask) >= 0 {
			hit += "/" + maskToPrefix(rt.Mask)
		}
		vars := i18n.Vars{
			"n": len(catchAll), "prefix": maxPrefix, "ifaces": strings.Join(names, ","),
			"queried": rt.Queried, "hit": hit, "iface": rt.Interface,
		}
		f := newFinding(lang, model.SevWarn, "ROUTE_CATCHALL_TUN", "route", vars)
		f.Detail = detail(lang, "ROUTE_CATCHALL_TUN", vars)
		fs = append(fs, f)
	}

	if netparse.IsFakeIPString(rt.Gateway) {
		vars := i18n.Vars{"queried": rt.Queried, "gateway": rt.Gateway}
		f := newFinding(lang, model.SevInfo, "ROUTE_GATEWAY_FAKEIP", "route", vars)
		f.Detail = detail(lang, "ROUTE_GATEWAY_FAKEIP", vars)
		fs = append(fs, f)
	}
	return fs
}

func maskToPrefix(mask string) string {
	if n := netparse.PrefixLen(mask); n >= 0 {
		return strconv.Itoa(n)
	}
	return mask
}

// ---------------------------------------------------------- policy routing

// stockIPRule reports whether a rule is one of the three rules every Linux host
// ships with (local / main / default at their canonical priorities).
func stockIPRule(rule model.IPRule) bool {
	switch rule.Table {
	case "local", "main", "default":
		return rule.Priority == 0 || rule.Priority == 32766 || rule.Priority == 32767
	}
	return false
}

// policyRules explains non-default `ip rule` entries. Tailscale installs its
// own table (52) and Clash/mihomo redirects with an fwmark → TUN table, so a
// policy-routing entry is a strong hint about which client owns the traffic.
func policyRules(r *model.Report) []model.Finding {
	if len(r.IPRules) == 0 {
		return nil
	}
	lang := langOf(r)
	var custom []model.IPRule
	for _, rule := range r.IPRules {
		if stockIPRule(rule) {
			continue
		}
		custom = append(custom, rule)
	}
	if len(custom) == 0 {
		return nil
	}
	parts := make([]string, 0, len(custom))
	for _, rule := range custom {
		desc := strconv.Itoa(rule.Priority) + ": from " + orAll(rule.From)
		if rule.To != "" {
			desc += " to " + rule.To
		}
		if rule.Action != "" {
			desc += " " + rule.Action
		}
		if rule.Table != "" {
			desc += " lookup " + rule.Table
		}
		parts = append(parts, desc)
	}
	vars := i18n.Vars{"n": len(custom), "rules": strings.Join(parts, i18n.T(lang, i18n.MsgListSep))}
	f := newFinding(lang, model.SevInfo, "POLICY_ROUTING", "route", vars)
	f.Detail = detail(lang, "POLICY_ROUTING", vars)
	return []model.Finding{f}
}

func orAll(s string) string {
	if strings.TrimSpace(s) == "" {
		return "all"
	}
	return s
}

// httpLikePorts are the ports a proxy client is guaranteed to understand and
// forward correctly. Anything else going through a fake-IP TUN is a gamble.
var httpLikePorts = map[int]bool{
	80: true, 443: true, 8000: true, 8008: true, 8080: true, 8443: true, 8888: true,
}

// portRules warns proactively about the classic "non-HTTP port swallowed by a
// fake-IP TUN" failure, before it is even observed.
func portRules(r *model.Report) []model.Finding {
	if r.Mode != "target" || !r.DNS.FakeIP || len(r.Routes) == 0 {
		return nil
	}
	rt := r.Routes[0]
	if !netparse.IsTunnelInterface(rt.Interface) {
		return nil
	}
	port := r.Target.Port
	if httpLikePorts[port] {
		return nil
	}
	lang := langOf(r)
	vars := i18n.Vars{
		"port": port, "host": r.Target.Host, "iface": rt.Interface,
		"ips": strings.Join(r.DNS.SystemIPs, ", "),
	}
	f := newFinding(lang, model.SevWarn, "PORT_NONHTTP_ON_TUN", "route", vars)
	f.Detail = detail(lang, "PORT_NONHTTP_ON_TUN", vars)
	return []model.Finding{f}
}

// ---------------------------------------------------------------- tcp rules

// envProxyPathOK reports whether the environment-variable proxy chain actually
// works end to end: the TCP tunnel through the proxy came up *and* an
// application-layer probe (TLS or HTTP) through that tunnel succeeded.
//
// When it is true, a failing direct path is the expected shape of a
// "proxy-only egress" environment and must not be reported as a blocking
// problem.
func envProxyPathOK(r *model.Report) bool {
	if !r.Env.Any() {
		return false
	}
	tunnelOK := false
	for _, t := range r.Probes.TCP {
		if t.Mode == "proxy" && t.OK {
			tunnelOK = true
			break
		}
	}
	if !tunnelOK {
		return false
	}
	for _, h := range r.Probes.HTTP {
		if h.Mode == "proxy" && h.OK {
			return true
		}
	}
	if r.Probes.TLSViaProxy != nil && r.Probes.TLSViaProxy.Attempted && r.Probes.TLSViaProxy.OK {
		return true
	}
	return false
}

func tcpRules(r *model.Report, in Input) []model.Finding {
	lang := in.lang()
	var fs []model.Finding
	proxyOK := envProxyPathOK(r)
	for _, t := range r.Probes.TCP {
		if !t.OK {
			if t.Mode == "direct" && proxyOK {
				vars := i18n.Vars{"host": r.Target.Host, "port": r.Target.Port, "err": t.Err}
				f := newFinding(lang, model.SevInfo, "TCP_DIRECT_BLOCKED_PROXY_OK", "tcp", vars)
				f.Detail = detail(lang, "TCP_DIRECT_BLOCKED_PROXY_OK", vars)
				fs = append(fs, f)
				continue
			}
			vars := i18n.Vars{
				"mode": t.Mode, "host": r.Target.Host, "port": r.Target.Port, "err": t.Err,
			}
			f := newFinding(lang, model.SevCritical, "TCP_FAIL", "tcp", vars)
			f.Detail = detail(lang, "TCP_FAIL", vars)
			fs = append(fs, f)
			continue
		}
		if t.LocalAgent {
			vars := i18n.Vars{
				"ip": t.RemoteIP, "mode": t.Mode,
				"ms": strconv.FormatFloat(t.DurationMs, 'f', 1, 64),
			}
			f := newFinding(lang, model.SevWarn, "TCP_ANSWERED_LOCALLY", "tcp", vars)
			f.Detail = detail(lang, "TCP_ANSWERED_LOCALLY", vars)
			if e := tunEvidence(r, t.Mode); e != nil {
				f.Detail += i18n.T(lang, i18n.MsgKtraceTUNEvidence, i18n.Vars{"iface": e.EgressIface})
			}
			fs = append(fs, f)
		}
		if t.Mode == "proxy" {
			vars := i18n.Vars{
				"proxy": t.ViaProxy, "kind": t.ProxyKind,
				"host": r.Target.Host, "port": r.Target.Port,
				"ms": strconv.FormatFloat(t.DurationMs, 'f', 1, 64),
			}
			f := newFinding(lang, model.SevInfo, "TCP_VIA_ENV_PROXY", "tcp", vars)
			f.Detail = detail(lang, "TCP_VIA_ENV_PROXY", vars)
			fs = append(fs, f)
		}
	}
	return fs
}

// ------------------------------------------------------------- banner rules

func bannerRules(r *model.Report) []model.Finding {
	lang := langOf(r)
	b := r.Probes.Banner
	if !b.Attempted {
		if b.SkippedReason != "" {
			f := newFinding(lang, model.SevInfo, "L7_BANNER_SKIPPED", "l7", nil)
			f.Detail = b.SkippedReason
			return []model.Finding{f}
		}
		return nil
	}
	port := r.Target.Port
	if b.OK {
		vars := i18n.Vars{"port": port, "bytes": b.Bytes, "preview": strconv.Quote(b.Preview)}
		f := newFinding(lang, model.SevOK, "L7_BANNER_OK", "l7", vars)
		f.Detail = detail(lang, "L7_BANNER_OK", vars)
		return []model.Finding{f}
	}
	if isTimeoutErr(b.Err) {
		vars := i18n.Vars{
			"port": port, "err": b.Err,
			"ms": strconv.FormatFloat(b.DurationMs, 'f', 0, 64),
		}
		f := newFinding(lang, model.SevCritical, "L7_SWALLOWED", "l7", vars)
		f.Detail = detail(lang, "L7_SWALLOWED", vars)
		return []model.Finding{f}
	}
	vars := i18n.Vars{"port": port, "err": b.Err}
	f := newFinding(lang, model.SevCritical, "L7_BANNER_FAIL", "l7", vars)
	f.Detail = detail(lang, "L7_BANNER_FAIL", vars)
	return []model.Finding{f}
}

func isTimeoutErr(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "timeout") || strings.Contains(l, "timed out") || strings.Contains(l, "deadline")
}

// ---------------------------------------------------------------- tls rules

func tlsRules(r *model.Report, in Input) []model.Finding {
	lang := in.lang()
	var fs []model.Finding
	t := r.Probes.TLS
	viaProxy := r.Probes.TLSViaProxy

	// A handshake through the environment proxy is reported on its own so a
	// proxy-only environment still shows the remote certificate / MITM state.
	if viaProxy != nil && viaProxy.Attempted {
		if viaProxy.OK {
			fs = append(fs, tlsOutcomeFindings(lang, *viaProxy, "TLS_VIA_PROXY_")...)
		} else {
			f := newFinding(lang, model.SevWarn, "TLS_VIA_PROXY_FAIL", "tls", nil)
			f.Detail = viaProxy.Err
			fs = append(fs, f)
		}
	}

	if !t.Attempted {
		if t.SkippedReason != "" {
			f := newFinding(lang, model.SevInfo, "TLS_SKIPPED", "tls", nil)
			f.Detail = t.SkippedReason
			fs = append(fs, f)
		}
		return fs
	}
	if !t.OK {
		if envProxyPathOK(r) {
			vars := i18n.Vars{"err": t.Err}
			f := newFinding(lang, model.SevInfo, "TLS_DIRECT_BLOCKED_PROXY_OK", "tls", vars)
			f.Detail = detail(lang, "TLS_DIRECT_BLOCKED_PROXY_OK", vars)
			fs = append(fs, f)
			return fs
		}
		f := newFinding(lang, model.SevCritical, "TLS_FAIL", "tls", nil)
		f.Detail = t.Err
		fs = append(fs, f)
		return fs
	}
	fs = append(fs, tlsOutcomeFindings(lang, t, "TLS_")...)
	return fs
}

// tlsOutcomeFindings classifies a successful handshake. codePrefix lets the
// direct and the via-proxy handshake carry distinct finding codes.
func tlsOutcomeFindings(lang i18n.Lang, t model.TLSResult, codePrefix string) []model.Finding {
	switch {
	case t.MITMSuspect:
		code := codePrefix + "MITM"
		vars := i18n.Vars{"reason": t.MITMReason, "subject": t.LeafSubject, "issuer": t.LeafIssuer}
		f := newFinding(lang, model.SevCritical, code, "tls", vars)
		f.Detail = detail(lang, code, vars)
		return []model.Finding{f}
	case t.Verified:
		code := codePrefix + "OK"
		vars := i18n.Vars{
			"version": t.Version, "cipher": t.CipherSuite,
			"alpn": t.ALPN, "issuer": t.LeafIssuer,
		}
		f := newFinding(lang, model.SevOK, code, "tls", vars)
		f.Detail = detail(lang, code, vars)
		return []model.Finding{f}
	default:
		code := codePrefix + "UNVERIFIED"
		vars := i18n.Vars{"subject": t.LeafSubject, "issuer": t.LeafIssuer, "err": t.VerifyErr}
		f := newFinding(lang, model.SevWarn, code, "tls", vars)
		f.Detail = detail(lang, code, vars)
		return []model.Finding{f}
	}
}

// --------------------------------------------------------------- http rules

func httpRules(r *model.Report) []model.Finding {
	lang := langOf(r)
	var fs []model.Finding
	proxyOK := envProxyPathOK(r)
	for _, h := range r.Probes.HTTP {
		if h.SkippedReason != "" {
			f := newFinding(lang, model.SevInfo, "HTTP_SKIPPED", "http", i18n.Vars{"label": h.Label})
			f.Detail = h.SkippedReason
			fs = append(fs, f)
			continue
		}
		if !h.OK {
			if h.Mode == "direct" && proxyOK {
				vars := i18n.Vars{"label": h.Label, "err": h.Err}
				f := newFinding(lang, model.SevInfo, "HTTP_DIRECT_BLOCKED_PROXY_OK", "http", vars)
				f.Detail = detail(lang, "HTTP_DIRECT_BLOCKED_PROXY_OK", vars)
				fs = append(fs, f)
				continue
			}
			f := newFinding(lang, model.SevCritical, "HTTP_FAIL", "http", i18n.Vars{"label": h.Label})
			f.Detail = h.Err
			fs = append(fs, f)
			continue
		}
		vars := i18n.Vars{
			"label": h.Label, "status": h.Status, "statustext": h.StatusText,
			"proto": h.Proto, "server": h.Server,
		}
		var code string
		var sev model.Severity
		switch {
		case h.Status == 401 || h.Status == 403:
			code, sev = "HTTP_AUTH_REQUIRED", model.SevOK
		case h.Status >= 500:
			code, sev = "HTTP_5XX", model.SevWarn
		case h.Status >= 400:
			code, sev = "HTTP_4XX", model.SevInfo
		default:
			code, sev = "HTTP_OK", model.SevOK
		}
		f := newFinding(lang, sev, code, "http", vars)
		f.Detail = detail(lang, code, vars)
		fs = append(fs, f)
	}
	return fs
}

// wsNotOfferedStatus reports whether a non-101 WebSocket response simply means
// "this endpoint does not speak WebSocket" rather than "the link is broken".
func wsNotOfferedStatus(status int) bool {
	switch status {
	case 400, 401, 403, 404, 405, 426:
		return true
	}
	return false
}

// ------------------------------------------------------------- stream rules

func streamRules(r *model.Report, in Input) []model.Finding {
	lang := in.lang()
	var fs []model.Finding
	if in.EnableWS {
		w := r.Probes.WS
		switch {
		case !w.Attempted:
		case w.OK:
			vars := i18n.Vars{"path": w.Path, "note": w.Note}
			f := newFinding(lang, model.SevOK, "WS_OK", "ws", vars)
			f.Detail = detail(lang, "WS_OK", vars)
			fs = append(fs, f)
		case wsNotOfferedStatus(w.Status):
			vars := i18n.Vars{"path": w.Path, "status": w.Status, "note": w.Note}
			f := newFinding(lang, model.SevInfo, "WS_NOT_OFFERED", "ws", vars)
			f.Detail = detail(lang, "WS_NOT_OFFERED", vars)
			fs = append(fs, f)
		default:
			vars := i18n.Vars{"path": w.Path, "status": w.Status, "note": w.Note, "err": w.Err}
			f := newFinding(lang, model.SevWarn, "WS_FAIL", "ws", vars)
			f.Detail = detail(lang, "WS_FAIL", vars)
			fs = append(fs, f)
		}
	}
	if in.EnableSSE {
		s := r.Probes.SSE
		switch {
		case !s.Attempted:
		case s.OK:
			vars := i18n.Vars{
				"path": s.Path, "events": s.Events,
				"first": strconv.FormatFloat(s.FirstEventMs, 'f', 0, 64),
				"alive": strconv.FormatFloat(s.AliveAfterMs, 'f', 0, 64),
			}
			f := newFinding(lang, model.SevOK, "SSE_OK", "sse", vars)
			f.Detail = detail(lang, "SSE_OK", vars)
			fs = append(fs, f)
		case s.Status >= 400:
			vars := i18n.Vars{"path": s.Path, "status": s.Status, "note": s.Note}
			f := newFinding(lang, model.SevInfo, "SSE_NOT_OFFERED", "sse", vars)
			f.Detail = detail(lang, "SSE_NOT_OFFERED", vars)
			fs = append(fs, f)
		default:
			vars := i18n.Vars{
				"path": s.Path, "status": s.Status, "contenttype": s.ContentType,
				"note": s.Note, "err": s.Err,
			}
			f := newFinding(lang, model.SevWarn, "SSE_FAIL", "sse", vars)
			f.Detail = detail(lang, "SSE_FAIL", vars)
			fs = append(fs, f)
		}
	}
	return fs
}

// ----------------------------------------------------------- process rules

func processRules(r *model.Report) []model.Finding {
	p := r.Process
	if p == nil {
		return nil
	}
	lang := langOf(r)
	var fs []model.Finding
	var flows []model.KernelFlow // connections of the --watch window
	if r.KernelTrace != nil {
		flows = r.KernelTrace.Flows
	}
	if p.Err != "" {
		f := newFinding(lang, model.SevWarn, "PROC_INSPECT_FAILED", "process", nil)
		f.Detail = p.Err
		fs = append(fs, f)
		if len(flows) == 0 {
			return fs
		}
	}
	if len(p.Sockets) == 0 && len(flows) == 0 {
		vars := i18n.Vars{"pids": p.PIDs}
		f := newFinding(lang, model.SevInfo, "PROC_NO_SOCKETS", "process", vars)
		f.Detail = detail(lang, "PROC_NO_SOCKETS", vars)
		fs = append(fs, f)
		return fs
	}

	var fake, cgnat, loop, pub int
	var peers []string
	inSnapshot := map[string]bool{}
	for _, s := range p.Sockets {
		if s.RemoteAddr == "" {
			continue
		}
		peers = append(peers, s.RemoteAddr)
		inSnapshot[HostPort(s.LocalAddr, s.LocalPort)+" "+HostPort(s.RemoteAddr, s.RemotePort)] = true
	}
	for _, f := range flows {
		// The snapshot is taken while the trace runs, so both can hold the
		// same connection.
		host, _, err := net.SplitHostPort(f.RemoteAddr)
		if err != nil || inSnapshot[f.LocalAddr+" "+f.RemoteAddr] {
			continue
		}
		peers = append(peers, host)
	}
	for _, peer := range peers {
		switch netparse.ClassifyString(peer).Category {
		case netparse.CatFakeIP:
			fake++
		case netparse.CatCGNAT:
			cgnat++
		case netparse.CatLoopback:
			loop++
		default:
			pub++
		}
	}
	if fake > 0 {
		total := fake + cgnat + loop + pub
		titleID := i18n.FindingTitle("PROC_TRAFFIC_FAKEIP")
		if fake == total {
			titleID = i18n.MsgID(string(i18n.FindingTitle("PROC_TRAFFIC_FAKEIP")) + ".all")
		}
		vars := i18n.Vars{"fake": fake, "total": total}
		f := model.Finding{
			Severity: model.SevWarn,
			Code:     "PROC_TRAFFIC_FAKEIP",
			Layer:    "process",
			Title:    i18n.T(lang, titleID),
			Detail:   detail(lang, "PROC_TRAFFIC_FAKEIP", vars),
			Action:   i18n.T(lang, i18n.FindingAction("PROC_TRAFFIC_FAKEIP")),
		}
		fs = append(fs, f)
	}
	if cgnat > 0 {
		vars := i18n.Vars{"n": cgnat}
		f := newFinding(lang, model.SevInfo, "PROC_TRAFFIC_TAILSCALE", "process", vars)
		f.Detail = detail(lang, "PROC_TRAFFIC_TAILSCALE", vars)
		fs = append(fs, f)
	}
	if pub > 0 && fake > 0 {
		vars := i18n.Vars{"pub": pub, "fake": fake}
		f := newFinding(lang, model.SevWarn, "PROC_SPLIT_PATH", "process", vars)
		f.Detail = detail(lang, "PROC_SPLIT_PATH", vars)
		fs = append(fs, f)
	}
	fs = append(fs, connFailures(lang, flows)...)
	return fs
}

// Helper for tests and callers that need a printable host:port.
func HostPort(host string, port int) string {
	return netparse.JoinHostPort(host, port)
}
