// Package render turns a Report into the terminal path topology (or JSON).
package render

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

// Level is the visual severity of a line.
type Level int

// Levels, from neutral to alarming.
const (
	LInfo Level = iota
	LOK
	LWarn
	LCrit
	LDim
)

// Item is one rendered line inside a section.
type Item struct {
	Prefix string
	Text   string
	Level  Level
	Note   string
}

// Section is one layer of the path chain.
type Section struct {
	Title string
	Items []Item
}

// Options controls rendering.
type Options struct {
	Color bool
	// Lang overrides Report.Lang. Empty means "use the report's language".
	Lang i18n.Lang
}

// palette holds the ANSI escapes used when colour is on.
type palette struct {
	reset, bold, dim, red, yellow, green, cyan, magenta string
}

func newPalette(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{
		reset:   "\x1b[0m",
		bold:    "\x1b[1m",
		dim:     "\x1b[2m",
		red:     "\x1b[31m",
		yellow:  "\x1b[33m",
		green:   "\x1b[32m",
		cyan:    "\x1b[36m",
		magenta: "\x1b[35m",
	}
}

func (p palette) wrap(level Level, s string) string {
	switch level {
	case LCrit:
		return p.red + s + p.reset
	case LWarn:
		return p.yellow + s + p.reset
	case LOK:
		return p.green + s + p.reset
	case LDim:
		return p.dim + s + p.reset
	default:
		return s
	}
}

// langOf resolves the rendering language: the explicit option wins, then the
// report's own language, then the built-in default.
func langOf(r *model.Report, opts Options) i18n.Lang {
	if opts.Lang != "" {
		return i18n.OrDefault(opts.Lang)
	}
	if r != nil && r.Lang != "" {
		return i18n.OrDefault(i18n.Lang(r.Lang))
	}
	return i18n.Default
}

// Render draws the whole report.
func Render(r *model.Report, attr diagnose.Attribution, opts Options) string {
	p := newPalette(opts.Color)
	lang := langOf(r, opts)
	var b strings.Builder

	b.WriteString(p.bold + fmt.Sprintf("NetPath-Doctor %s", r.Version) + p.reset)
	b.WriteString(p.dim + fmt.Sprintf("  ·  %s  ·  %s", r.Platform, r.GeneratedAt.Format("2006-01-02 15:04:05")) + p.reset)
	b.WriteString("\n")
	if r.Mode == "target" {
		b.WriteString(p.bold + i18n.T(lang, i18n.MsgRenderTarget) + p.reset + targetLine(r))
	} else {
		b.WriteString(p.bold + i18n.T(lang, i18n.MsgRenderMode) + p.reset + r.Mode + "  " + processHeadline(r))
	}
	b.WriteString("\n\n")

	sections := buildSections(r, attr, lang)
	for i, s := range sections {
		if len(s.Items) == 0 {
			continue
		}
		b.WriteString(p.cyan + fmt.Sprintf("[%d] %s", i+1, s.Title) + p.reset + "\n")
		for j, it := range s.Items {
			prefix := it.Prefix
			if prefix == "" {
				if j == len(s.Items)-1 {
					prefix = "└─"
				} else {
					prefix = "├─"
				}
			}
			line := "    " + prefix + " " + it.Text
			if it.Note != "" {
				line += "  " + it.Note
			}
			b.WriteString(p.wrap(it.Level, line) + "\n")
		}
		if i != len(sections)-1 {
			b.WriteString(p.dim + "      │" + p.reset + "\n")
		}
	}

	b.WriteString("\n")
	b.WriteString(p.bold + i18n.T(lang, i18n.MsgRenderFindings) + p.reset + "\n")
	if len(r.Findings) == 0 {
		b.WriteString("  " + i18n.T(lang, i18n.MsgRenderNone) + "\n")
	}
	for _, f := range r.Findings {
		b.WriteString("  " + findingLine(p, f) + "\n")
	}
	b.WriteString("\n" + p.bold + i18n.T(lang, i18n.MsgRenderVerdict) + p.reset + r.Verdict + "\n")
	b.WriteString(p.dim + i18n.T(lang, i18n.MsgRenderDuration, i18n.Vars{
		"ms": strconv.FormatFloat(r.DurationMs, 'f', 0, 64),
	}) + p.reset + "\n")
	return b.String()
}

func findingLine(p palette, f model.Finding) string {
	tag := "INFO"
	lvl := LInfo
	switch f.Severity {
	case model.SevCritical:
		tag, lvl = "CRIT", LCrit
	case model.SevWarn:
		tag, lvl = "WARN", LWarn
	case model.SevOK:
		tag, lvl = " OK ", LOK
	}
	head := fmt.Sprintf("[%s] %-24s %s", tag, f.Code, f.Title)
	out := p.wrap(lvl, head)
	out += "\n         " + f.Detail
	if f.Action != "" {
		out += "\n         " + p.dim + "→ " + f.Action + p.reset
	}
	return out
}

func targetLine(r *model.Report) string {
	t := r.Target
	if strings.Contains(t.Raw, "://") {
		s := t.Scheme + "://" + netparse.JoinHostPort(t.Host, t.Port)
		if t.Path != "" && t.Path != "/" {
			s += t.Path
		}
		return s
	}
	return netparse.JoinHostPort(t.Host, t.Port)
}

func processHeadline(r *model.Report) string {
	if r.Process == nil {
		return ""
	}
	return fmt.Sprintf("%s pid=%v", r.Process.Command, r.Process.PIDs)
}

// --------------------------------------------------------------- sections

func buildSections(r *model.Report, attr diagnose.Attribution, lang i18n.Lang) []Section {
	var out []Section
	out = append(out, processSection(r, lang)...)
	out = append(out, envSection(r, lang)...)
	out = append(out, sysProxySection(r, lang)...)
	out = append(out, agentSection(r, lang)...)
	if r.Mode != "target" {
		// Process mode has no target to trace; showing eleven empty sections
		// would only bury the socket list.
		return append(out, ktraceSection(r, lang)...)
	}
	out = append(out, dnsSection(r, lang)...)
	out = append(out, routeSection(r, attr, lang)...)
	out = append(out, ifaceSection(r, attr, lang)...)
	out = append(out, tcpSection(r, lang)...)
	out = append(out, ktraceSection(r, lang)...)
	out = append(out, bannerSection(r, lang)...)
	out = append(out, tlsSection(r, lang)...)
	out = append(out, httpSection(r, lang)...)
	out = append(out, wsSection(r, lang)...)
	out = append(out, sseSection(r, lang)...)
	return out
}

func agentSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionAgents)}
	if len(r.Agents) == 0 {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgAgentsNone), Level: LDim})
		return []Section{s}
	}
	for _, a := range r.Agents {
		s.Items = append(s.Items, Item{
			Text:  fmt.Sprintf("%s (pid %d)", a.Name, a.PID),
			Level: LInfo,
			Note:  "kind=" + a.Kind,
		})
	}
	return []Section{s}
}

func processSection(r *model.Report, lang i18n.Lang) []Section {
	if r.Process == nil {
		return []Section{{Title: i18n.T(lang, i18n.MsgSectionProcess), Items: []Item{{
			Text:  i18n.T(lang, i18n.MsgProcNotBound),
			Level: LDim,
		}}}}
	}
	p := r.Process
	s := Section{Title: i18n.T(lang, i18n.MsgSectionProcess)}
	s.Items = append(s.Items, Item{Text: fmt.Sprintf("%s  pid=%v", p.Command, p.PIDs), Level: LInfo})
	if p.Note != "" {
		s.Items = append(s.Items, Item{Text: p.Note, Level: LDim})
	}
	if p.Err != "" {
		s.Items = append(s.Items, Item{
			Text:   i18n.T(lang, i18n.MsgProcReadFailed, i18n.Vars{"err": p.Err}),
			Level:  LCrit,
			Prefix: "✗",
		})
		return []Section{s}
	}
	for _, sock := range p.Sockets {
		level := LInfo
		note := ""
		if sock.RemoteAddr != "" {
			c := netparse.ClassifyString(sock.RemoteAddr)
			switch c.Category {
			case netparse.CatFakeIP:
				level = LWarn
				note = i18n.T(lang, i18n.MsgProcNoteFakeIP)
			case netparse.CatCGNAT:
				note = i18n.T(lang, i18n.MsgProcNoteCGNAT)
			case netparse.CatLoopback:
				note = i18n.T(lang, i18n.MsgProcNoteLoopback)
			}
		}
		text := fmt.Sprintf("%-4s %s:%d", sock.Proto, sock.LocalAddr, sock.LocalPort)
		if sock.RemoteAddr != "" {
			text += fmt.Sprintf(" → %s:%d", sock.RemoteAddr, sock.RemotePort)
		}
		if sock.State != "" {
			text += "  [" + sock.State + "]"
		}
		s.Items = append(s.Items, Item{Text: text, Level: level, Note: note})
	}
	if len(p.Sockets) == 0 {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgProcNoSockets), Level: LDim})
	}
	return []Section{s}
}

func envSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionEnv)}
	e := r.Env
	if !e.Any() {
		s.Items = append(s.Items, Item{
			Text:  i18n.T(lang, i18n.MsgEnvNone),
			Level: LOK,
		})
		if e.NoProxy != "" {
			s.Items = append(s.Items, Item{Text: "NO_PROXY=" + e.NoProxy, Level: LDim})
		}
		return []Section{s}
	}
	for _, kv := range []struct{ k, v string }{
		{"HTTP_PROXY", e.HTTPProxy},
		{"HTTPS_PROXY", e.HTTPSProxy},
		{"ALL_PROXY", e.AllProxy},
		{"NO_PROXY", e.NoProxy},
	} {
		if kv.v == "" {
			continue
		}
		level := LInfo
		note := ""
		if kv.k != "NO_PROXY" {
			if host, port := netparse.ProxyHostPort(kv.v); host != "" {
				note = fmt.Sprintf("→ %s:%d (%s)", host, port, netparse.ProxyKind(kv.v))
				if netparse.IsFakeIPString(host) {
					level = LCrit
					note += " " + i18n.T(lang, i18n.MsgEnvNoteFakeIP)
				}
			}
		}
		s.Items = append(s.Items, Item{Text: kv.k + "=" + kv.v, Level: level, Note: note})
	}
	return []Section{s}
}

func sysProxySection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionSysProxy)}
	if r.SysProxy == nil {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgSysProxyNoPlat), Level: LDim})
		return []Section{s}
	}
	sp := r.SysProxy
	if !sp.Any() {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgSysProxyAllOff), Level: LOK})
		return []Section{s}
	}
	if sp.HTTPEnabled {
		s.Items = append(s.Items, Item{Text: "HTTP  → " + sp.HTTPAddr, Level: LInfo})
	}
	if sp.HTTPSEnabled {
		s.Items = append(s.Items, Item{Text: "HTTPS → " + sp.HTTPSAddr, Level: LInfo})
	}
	if sp.SOCKSEnabled {
		s.Items = append(s.Items, Item{Text: "SOCKS → " + sp.SOCKSAddr, Level: LInfo})
	}
	if sp.PACEnabled {
		s.Items = append(s.Items, Item{Text: "PAC   → " + sp.PACURL, Level: LInfo})
	}
	return []Section{s}
}

func dnsSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionDNS)}
	d := r.DNS
	if d.Skipped {
		s.Items = append(s.Items, Item{Text: d.SkippedReason, Level: LDim})
		return []Section{s}
	}
	if r.DNSConfig != nil {
		var ns []string
		for _, res := range r.DNSConfig.Resolvers {
			if res.Domain != "" && !res.Scoped {
				continue
			}
			ns = append(ns, res.Nameservers...)
		}
		if len(ns) == 0 {
			for _, res := range r.DNSConfig.Resolvers {
				ns = append(ns, res.Nameservers...)
			}
		}
		if len(ns) > 0 {
			s.Items = append(s.Items, Item{
				Text: i18n.T(lang, i18n.MsgDNSUpstream, i18n.Vars{
					"ns": strings.Join(dedupe(ns), ", "),
				}),
				Level: LDim,
			})
		}
		for _, res := range r.DNSConfig.Resolvers {
			if res.Domain != "" || res.Scoped {
				continue
			}
			if len(res.Nameservers) == 0 {
				continue
			}
			s.Items = append(s.Items, Item{
				Text:  fmt.Sprintf("resolver#%d %s", res.Index, strings.Join(res.Nameservers, ",")),
				Level: LDim,
				Note:  res.Reach,
			})
		}
	}
	for _, src := range d.Sources {
		level := LInfo
		text := fmt.Sprintf("%-26s", src.Name)
		if src.Err != "" {
			s.Items = append(s.Items, Item{
				Text:  text + "✗ " + src.Err,
				Level: LWarn,
				Note:  fmt.Sprintf("%.0fms", src.DurationMs),
			})
			continue
		}
		if len(src.IPs) == 0 {
			s.Items = append(s.Items, Item{
				Text:  text + i18n.T(lang, i18n.MsgDNSNoRecord),
				Level: LWarn,
				Note:  fmt.Sprintf("%.0fms", src.DurationMs),
			})
			continue
		}
		if _, reason := netparse.AnyFakeIP(src.IPs); reason != "" {
			level = LWarn
		}
		s.Items = append(s.Items, Item{
			Text:  text + strings.Join(src.IPs, ", "),
			Level: level,
			Note:  fmt.Sprintf("%.0fms", src.DurationMs),
		})
	}
	if d.FakeIP {
		s.Items = append(s.Items, Item{
			Prefix: "⚠",
			Text:   i18n.T(lang, i18n.MsgDNSFakeIPLabel) + d.FakeIPReason,
			Level:  LWarn,
		})
	}
	if d.Hijacked {
		s.Items = append(s.Items, Item{
			Prefix: "⚠",
			Text:   i18n.T(lang, i18n.MsgDNSHijackLabel) + d.HijackReason,
			Level:  LCrit,
		})
	}
	if len(d.ReferenceIPs) > 0 && !d.Hijacked {
		s.Items = append(s.Items, Item{
			Text: i18n.T(lang, i18n.MsgDNSReference, i18n.Vars{
				"via": d.ReferenceVia, "ips": strings.Join(d.ReferenceIPs, ", "),
			}),
			Level: LDim,
		})
	}
	return []Section{s}
}

func routeSection(r *model.Report, attr diagnose.Attribution, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionRoute)}
	if len(r.Routes) == 0 {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgRouteNoAddr), Level: LDim})
		return []Section{s}
	}
	for _, rt := range r.Routes {
		if rt.Err != "" {
			s.Items = append(s.Items, Item{
				Text: i18n.T(lang, i18n.MsgRouteQueryFailed, i18n.Vars{
					"addr": rt.Queried, "err": rt.Err,
				}),
				Level:  LWarn,
				Prefix: "✗",
			})
			continue
		}
		head := fmt.Sprintf("%s → %s", rt.Queried, rt.Source)
		s.Items = append(s.Items, Item{Text: head, Level: LDim})
		line := fmt.Sprintf("destination %s", rt.Destination)
		if rt.Mask != "" {
			line += fmt.Sprintf(" mask %s (/%s)", rt.Mask, prefixOf(rt.Mask))
		}
		s.Items = append(s.Items, Item{Text: line, Level: LInfo})
		if rt.Gateway != "" {
			level := LInfo
			note := ""
			if netparse.IsFakeIPString(rt.Gateway) {
				level = LWarn
				note = i18n.T(lang, i18n.MsgRouteFakeIPGW)
			}
			s.Items = append(s.Items, Item{Text: "gateway " + rt.Gateway, Level: level, Note: note})
		} else {
			s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgRouteOnLink), Level: LInfo})
		}
		s.Items = append(s.Items, Item{
			Text:  "interface " + rt.Interface,
			Level: LInfo,
			Note:  fmt.Sprintf("mtu %d flags %s", rt.MTU, strings.Join(rt.Flags, ",")),
		})
	}
	return []Section{s}
}

func ifaceSection(r *model.Report, attr diagnose.Attribution, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionIface)}
	if len(r.Interfaces) == 0 {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgIfaceNone), Level: LDim})
		return []Section{s}
	}
	for _, ifc := range r.Interfaces {
		level := LInfo
		note := ""
		switch ifc.Kind {
		case "tun-fakeip":
			level = LWarn
			note = i18n.T(lang, i18n.MsgIfaceNoteFakeIP)
		case "tailscale":
			note = i18n.T(lang, i18n.MsgIfaceNoteTails)
		case "tun":
			note = i18n.T(lang, i18n.MsgIfaceNoteTUN)
		case "physical":
			note = i18n.T(lang, i18n.MsgIfaceNotePhys)
		}
		text := fmt.Sprintf("%s kind=%s mtu=%d", ifc.Name, ifc.Kind, ifc.MTU)
		if len(ifc.IPv4) > 0 {
			text += " " + strings.Join(ifc.IPv4, ",")
		}
		if ifc.Status != "" {
			text += " status=" + ifc.Status
		}
		s.Items = append(s.Items, Item{Text: text, Level: level, Note: note})
	}
	if attr.Owner != "" {
		level := LInfo
		if attr.Kind == "fakeip-tun" {
			level = LWarn
		}
		s.Items = append(s.Items, Item{
			Text:  i18n.T(lang, i18n.MsgIfaceOwner, i18n.Vars{"owner": attr.Owner}),
			Level: level,
			Note:  fmt.Sprintf("pid=%d confidence=%s", attr.PID, attr.Confidence),
		})
		if attr.Basis != "" {
			s.Items = append(s.Items, Item{
				Text:  i18n.T(lang, i18n.MsgIfaceBasis, i18n.Vars{"basis": attr.Basis}),
				Level: LDim,
			})
		}
	}
	return []Section{s}
}

func tcpSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionTCP)}
	if len(r.Probes.TCP) == 0 {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgTCPNotRun), Level: LDim})
		return []Section{s}
	}
	for _, t := range r.Probes.TCP {
		label := i18n.T(lang, i18n.MsgTCPLabelDirect)
		if t.Mode == "proxy" {
			label = i18n.T(lang, i18n.MsgTCPLabelProxy, i18n.Vars{"kind": t.ProxyKind})
		}
		if !t.OK {
			s.Items = append(s.Items, Item{
				Prefix: "✗",
				Text:   i18n.T(lang, i18n.MsgTCPFail, i18n.Vars{"label": label}),
				Level:  LCrit,
				Note:   t.Err,
			})
			continue
		}
		s.Items = append(s.Items, Item{
			Prefix: "✓",
			Text:   i18n.T(lang, i18n.MsgTCPOK, i18n.Vars{"label": label}),
			Level:  LOK,
			Note:   fmt.Sprintf("%.1fms  %s → %s", t.DurationMs, t.LocalAddr, t.RemoteAddr),
		})
		if item, ok := tcpInfoItem(lang, t); ok {
			s.Items = append(s.Items, item)
		}
		if t.LocalAgent {
			s.Items = append(s.Items, Item{
				Prefix: "⚠",
				Text:   i18n.T(lang, i18n.MsgTCPLocalAgent),
				Level:  LWarn,
			})
		}
	}
	return []Section{s}
}

// tcpInfoItem renders the kernel numbers a probe socket carried.
//
// It returns false when the probe has none, so a platform that cannot answer
// shows nothing at all rather than a line of zeroes. The wording depends on
// the scope: a probe that went through the environment proxy only ever
// measured the hop to the proxy and must not be read as the RTT to the target.
func tcpInfoItem(lang i18n.Lang, t model.TCPResult) (Item, bool) {
	if t.RTTMs == nil || t.Retransmits == nil {
		return Item{}, false
	}
	id := i18n.MsgTCPRTTTarget
	if t.RTTScope == model.RTTScopeProxy {
		id = i18n.MsgTCPRTTProxy
	}
	return Item{
		Prefix: "•",
		Text: i18n.T(lang, id, i18n.Vars{
			"rtt":     strconv.FormatFloat(*t.RTTMs, 'f', 2, 64),
			"retrans": *t.Retransmits,
		}),
		Level: LDim,
	}, true
}

func bannerSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionBanner)}
	b := r.Probes.Banner
	if !b.Attempted {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgBannerNotApply), Level: LDim})
		return []Section{s}
	}
	if b.OK {
		s.Items = append(s.Items, Item{
			Prefix: "✓",
			Text:   i18n.T(lang, i18n.MsgBannerReceived, i18n.Vars{"bytes": b.Bytes}),
			Level:  LOK,
			Note:   fmt.Sprintf("%.0fms  %q", b.DurationMs, b.Preview),
		})
		return []Section{s}
	}
	s.Items = append(s.Items, Item{
		Prefix: "✗",
		Text:   i18n.T(lang, i18n.MsgBannerNone),
		Level:  LCrit,
		Note:   fmt.Sprintf("%.0fms  %s", b.DurationMs, b.Err),
	})
	return []Section{s}
}

func tlsSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionTLS)}
	t := r.Probes.TLS
	if !t.Attempted {
		reason := t.SkippedReason
		if reason == "" {
			reason = i18n.T(lang, i18n.MsgTLSNotRun)
		}
		s.Items = append(s.Items, Item{
			Text:  i18n.T(lang, i18n.MsgTLSSkipped, i18n.Vars{"reason": reason}),
			Level: LDim,
		})
		return []Section{s}
	}
	if !t.OK {
		s.Items = append(s.Items, Item{
			Prefix: "✗",
			Text:   i18n.T(lang, i18n.MsgTLSFail),
			Level:  LCrit,
			Note:   t.Err,
		})
		return []Section{s}
	}
	s.Items = append(s.Items, Item{
		Prefix: "✓",
		Text:   fmt.Sprintf("%s %s ALPN=%s", t.Version, t.CipherSuite, t.ALPN),
		Level:  LOK,
		Note:   fmt.Sprintf("%.1fms  chain=%d", t.DurationMs, t.ChainLen),
	})
	s.Items = append(s.Items, Item{Text: "Subject " + t.LeafSubject, Level: LDim})
	level := LDim
	note := ""
	if t.MITMSuspect {
		level = LCrit
		note = "⚠ " + t.MITMReason
	}
	s.Items = append(s.Items, Item{Text: "Issuer  " + t.LeafIssuer, Level: level, Note: note})
	if !t.Verified && t.VerifyErr != "" {
		s.Items = append(s.Items, Item{Text: "verify  " + t.VerifyErr, Level: LWarn})
	}
	return []Section{s}
}

func httpSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionHTTP)}
	if len(r.Probes.HTTP) == 0 {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgHTTPNotRun), Level: LDim})
		return []Section{s}
	}
	for _, h := range r.Probes.HTTP {
		if !h.OK {
			s.Items = append(s.Items, Item{
				Prefix: "✗",
				Text:   i18n.T(lang, i18n.MsgHTTPFail, i18n.Vars{"label": h.Label}),
				Level:  LCrit,
				Note:   h.Err,
			})
			continue
		}
		level := LOK
		switch {
		case h.Status >= 500:
			level = LWarn
		case h.Status >= 400:
			level = LInfo
		}
		s.Items = append(s.Items, Item{
			Prefix: "✓",
			Text:   fmt.Sprintf("%-14s %d %s", h.Label, h.Status, h.StatusText),
			Level:  level,
			Note:   fmt.Sprintf("%s %.0fms server=%s", h.Proto, h.DurationMs, h.Server),
		})
	}
	return []Section{s}
}

func wsSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionWS)}
	w := r.Probes.WS
	if !w.Attempted {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgWSDisabled), Level: LDim})
		return []Section{s}
	}
	if w.OK {
		s.Items = append(s.Items, Item{
			Prefix: "✓",
			Text:   "101 Switching Protocols",
			Level:  LOK,
			Note:   fmt.Sprintf("%.0fms %s", w.DurationMs, w.Note),
		})
		return []Section{s}
	}
	if w.Err != "" {
		s.Items = append(s.Items, Item{
			Prefix: "✗",
			Text:   i18n.T(lang, i18n.MsgWSFail),
			Level:  LCrit,
			Note:   w.Err,
		})
		return []Section{s}
	}
	s.Items = append(s.Items, Item{
		Prefix: "•",
		Text:   i18n.T(lang, i18n.MsgWSNoUpgrade, i18n.Vars{"status": w.Status}),
		Level:  LInfo,
		Note:   w.Note,
	})
	return []Section{s}
}

func sseSection(r *model.Report, lang i18n.Lang) []Section {
	s := Section{Title: i18n.T(lang, i18n.MsgSectionSSE)}
	x := r.Probes.SSE
	if !x.Attempted {
		s.Items = append(s.Items, Item{Text: i18n.T(lang, i18n.MsgSSEDisabled), Level: LDim})
		return []Section{s}
	}
	if x.OK {
		s.Items = append(s.Items, Item{
			Prefix: "✓",
			Text: i18n.T(lang, i18n.MsgSSEReceived, i18n.Vars{
				"events": x.Events,
				"first":  strconv.FormatFloat(x.FirstEventMs, 'f', 0, 64),
			}),
			Level: LOK,
			Note: i18n.T(lang, i18n.MsgSSEAlive, i18n.Vars{
				"ms": strconv.FormatFloat(x.AliveAfterMs, 'f', 0, 64),
			}),
		})
		return []Section{s}
	}
	if x.Err != "" {
		s.Items = append(s.Items, Item{
			Prefix: "✗",
			Text:   i18n.T(lang, i18n.MsgSSEFail),
			Level:  LCrit,
			Note:   x.Err,
		})
		return []Section{s}
	}
	s.Items = append(s.Items, Item{
		Prefix: "•",
		Text:   fmt.Sprintf("HTTP %d %s", x.Status, x.ContentType),
		Level:  LInfo,
		Note:   x.Note,
	})
	return []Section{s}
}

// ------------------------------------------------------------------ utils

func prefixOf(mask string) string {
	if n := netparse.PrefixLen(mask); n >= 0 {
		return strconv.Itoa(n)
	}
	return "?"
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

var _ = time.Now
