// Package render turns a Report into the terminal path topology (or JSON).
package render

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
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

// Render draws the whole report.
func Render(r *model.Report, attr diagnose.Attribution, opts Options) string {
	p := newPalette(opts.Color)
	var b strings.Builder

	b.WriteString(p.bold + fmt.Sprintf("NetPath-Doctor %s", r.Version) + p.reset)
	b.WriteString(p.dim + fmt.Sprintf("  ·  %s  ·  %s", r.Platform, r.GeneratedAt.Format("2006-01-02 15:04:05")) + p.reset)
	b.WriteString("\n")
	if r.Mode == "target" {
		b.WriteString(p.bold + "目标  " + p.reset + targetLine(r))
	} else {
		b.WriteString(p.bold + "模式  " + p.reset + r.Mode + "  " + processHeadline(r))
	}
	b.WriteString("\n\n")

	sections := buildSections(r, attr)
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
	b.WriteString(p.bold + "诊断结论" + p.reset + "\n")
	if len(r.Findings) == 0 {
		b.WriteString("  (无)\n")
	}
	for _, f := range r.Findings {
		b.WriteString("  " + findingLine(p, f) + "\n")
	}
	b.WriteString("\n" + p.bold + "总结  " + p.reset + r.Verdict + "\n")
	b.WriteString(p.dim + fmt.Sprintf("耗时 %.0fms", r.DurationMs) + p.reset + "\n")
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

func buildSections(r *model.Report, attr diagnose.Attribution) []Section {
	var out []Section
	out = append(out, processSection(r)...)
	out = append(out, envSection(r)...)
	out = append(out, sysProxySection(r)...)
	out = append(out, agentSection(r)...)
	if r.Mode != "target" {
		// Process mode has no target to trace; showing eleven empty sections
		// would only bury the socket list.
		return out
	}
	out = append(out, dnsSection(r)...)
	out = append(out, routeSection(r, attr)...)
	out = append(out, ifaceSection(r, attr)...)
	out = append(out, tcpSection(r)...)
	out = append(out, bannerSection(r)...)
	out = append(out, tlsSection(r)...)
	out = append(out, httpSection(r)...)
	out = append(out, wsSection(r)...)
	out = append(out, sseSection(r)...)
	return out
}

func agentSection(r *model.Report) []Section {
	s := Section{Title: "接管进程 / Agents"}
	if len(r.Agents) == 0 {
		s.Items = append(s.Items, Item{Text: "未发现已知的代理 / VPN 守护进程", Level: LDim})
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

func processSection(r *model.Report) []Section {
	if r.Process == nil {
		return []Section{{Title: "进程 / Process", Items: []Item{{
			Text:  "target 模式不绑定进程（用 --pid / --proc 可定位具体进程）",
			Level: LDim,
		}}}}
	}
	p := r.Process
	s := Section{Title: "进程 / Process"}
	s.Items = append(s.Items, Item{Text: fmt.Sprintf("%s  pid=%v", p.Command, p.PIDs), Level: LInfo})
	if p.Note != "" {
		s.Items = append(s.Items, Item{Text: p.Note, Level: LDim})
	}
	if p.Err != "" {
		s.Items = append(s.Items, Item{Text: "读取失败：" + p.Err, Level: LCrit, Prefix: "✗"})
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
				note = "⚠ fake-IP（被 TUN 接管）"
			case netparse.CatCGNAT:
				note = "Tailscale / overlay"
			case netparse.CatLoopback:
				note = "本机回环"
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
		s.Items = append(s.Items, Item{Text: "当前没有打开的网络套接字", Level: LDim})
	}
	return []Section{s}
}

func envSection(r *model.Report) []Section {
	s := Section{Title: "环境变量代理 / Env Proxy"}
	e := r.Env
	if !e.Any() {
		s.Items = append(s.Items, Item{
			Text:  "未设置 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY → 进程直连",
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
					note += " ✗ 代理地址本身是 fake-IP"
				}
			}
		}
		s.Items = append(s.Items, Item{Text: kv.k + "=" + kv.v, Level: level, Note: note})
	}
	return []Section{s}
}

func sysProxySection(r *model.Report) []Section {
	s := Section{Title: "系统代理 / System Proxy"}
	if r.SysProxy == nil {
		s.Items = append(s.Items, Item{Text: "该平台没有统一的系统代理配置", Level: LDim})
		return []Section{s}
	}
	sp := r.SysProxy
	if !sp.Any() {
		s.Items = append(s.Items, Item{Text: "系统代理全部关闭（HTTP/HTTPS/SOCKS/PAC）", Level: LOK})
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

func dnsSection(r *model.Report) []Section {
	s := Section{Title: "DNS 解析链 / DNS"}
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
				Text:  "上游 nameserver: " + strings.Join(dedupe(ns), ", "),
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
			s.Items = append(s.Items, Item{Text: text + "(无记录)", Level: LWarn, Note: fmt.Sprintf("%.0fms", src.DurationMs)})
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
			Text:   "FAKE-IP：" + d.FakeIPReason,
			Level:  LWarn,
		})
	}
	if d.Hijacked {
		s.Items = append(s.Items, Item{
			Prefix: "⚠",
			Text:   "HIJACK：" + d.HijackReason,
			Level:  LCrit,
		})
	}
	if len(d.ReferenceIPs) > 0 && !d.Hijacked {
		s.Items = append(s.Items, Item{
			Text:  fmt.Sprintf("参考（%s）：%s", d.ReferenceVia, strings.Join(d.ReferenceIPs, ", ")),
			Level: LDim,
		})
	}
	return []Section{s}
}

func routeSection(r *model.Report, attr diagnose.Attribution) []Section {
	s := Section{Title: "路由命中 / Route"}
	if len(r.Routes) == 0 {
		s.Items = append(s.Items, Item{Text: "没有可查询的地址", Level: LDim})
		return []Section{s}
	}
	for _, rt := range r.Routes {
		if rt.Err != "" {
			s.Items = append(s.Items, Item{Text: "查询 " + rt.Queried + " 失败：" + rt.Err, Level: LWarn, Prefix: "✗"})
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
				note = "fake-IP 网关"
			}
			s.Items = append(s.Items, Item{Text: "gateway " + rt.Gateway, Level: level, Note: note})
		} else {
			s.Items = append(s.Items, Item{Text: "gateway (on-link, 直连)", Level: LInfo})
		}
		s.Items = append(s.Items, Item{
			Text:  "interface " + rt.Interface,
			Level: LInfo,
			Note:  fmt.Sprintf("mtu %d flags %s", rt.MTU, strings.Join(rt.Flags, ",")),
		})
	}
	return []Section{s}
}

func ifaceSection(r *model.Report, attr diagnose.Attribution) []Section {
	s := Section{Title: "出口网卡 / Interface"}
	if len(r.Interfaces) == 0 {
		s.Items = append(s.Items, Item{Text: "没有网卡信息", Level: LDim})
		return []Section{s}
	}
	for _, ifc := range r.Interfaces {
		level := LInfo
		note := ""
		switch ifc.Kind {
		case "tun-fakeip":
			level = LWarn
			note = "fake-IP TUN"
		case "tailscale":
			note = "Tailscale / overlay"
		case "tun":
			note = "TUN"
		case "physical":
			note = "物理网卡"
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
			Text:  fmt.Sprintf("归属：%s", attr.Owner),
			Level: level,
			Note:  fmt.Sprintf("pid=%d confidence=%s", attr.PID, attr.Confidence),
		})
		if attr.Basis != "" {
			s.Items = append(s.Items, Item{Text: "依据：" + attr.Basis, Level: LDim})
		}
	}
	return []Section{s}
}

func tcpSection(r *model.Report) []Section {
	s := Section{Title: "TCP 三次握手 / TCP"}
	if len(r.Probes.TCP) == 0 {
		s.Items = append(s.Items, Item{Text: "未执行", Level: LDim})
		return []Section{s}
	}
	for _, t := range r.Probes.TCP {
		label := "直连 direct"
		if t.Mode == "proxy" {
			label = "经代理 proxy(" + t.ProxyKind + ")"
		}
		if !t.OK {
			s.Items = append(s.Items, Item{
				Prefix: "✗",
				Text:   fmt.Sprintf("%s 失败", label),
				Level:  LCrit,
				Note:   t.Err,
			})
			continue
		}
		s.Items = append(s.Items, Item{
			Prefix: "✓",
			Text:   fmt.Sprintf("%s  OK", label),
			Level:  LOK,
			Note:   fmt.Sprintf("%.1fms  %s → %s", t.DurationMs, t.LocalAddr, t.RemoteAddr),
		})
		if t.LocalAgent {
			s.Items = append(s.Items, Item{
				Prefix: "⚠",
				Text:   "对端是 fake-IP：握手由本机 TUN/代理应答，真实远端尚未验证",
				Level:  LWarn,
			})
		}
	}
	return []Section{s}
}

func bannerSection(r *model.Report) []Section {
	s := Section{Title: "应用层首包 / Banner"}
	b := r.Probes.Banner
	if !b.Attempted {
		s.Items = append(s.Items, Item{Text: "端口不适用（服务端不先发言，或已走 TLS）", Level: LDim})
		return []Section{s}
	}
	if b.OK {
		s.Items = append(s.Items, Item{
			Prefix: "✓",
			Text:   fmt.Sprintf("收到 %d 字节", b.Bytes),
			Level:  LOK,
			Note:   fmt.Sprintf("%.0fms  %q", b.DurationMs, b.Preview),
		})
		return []Section{s}
	}
	s.Items = append(s.Items, Item{
		Prefix: "✗",
		Text:   "没有收到任何应用层数据",
		Level:  LCrit,
		Note:   fmt.Sprintf("%.0fms  %s", b.DurationMs, b.Err),
	})
	return []Section{s}
}

func tlsSection(r *model.Report) []Section {
	s := Section{Title: "TLS 握手 / TLS"}
	t := r.Probes.TLS
	if !t.Attempted {
		reason := t.SkippedReason
		if reason == "" {
			reason = "未执行"
		}
		s.Items = append(s.Items, Item{Text: "跳过：" + reason, Level: LDim})
		return []Section{s}
	}
	if !t.OK {
		s.Items = append(s.Items, Item{Prefix: "✗", Text: "握手失败", Level: LCrit, Note: t.Err})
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

func httpSection(r *model.Report) []Section {
	s := Section{Title: "HTTP/1.1 & HTTP/2"}
	if len(r.Probes.HTTP) == 0 {
		s.Items = append(s.Items, Item{Text: "未执行", Level: LDim})
		return []Section{s}
	}
	for _, h := range r.Probes.HTTP {
		if !h.OK {
			s.Items = append(s.Items, Item{
				Prefix: "✗",
				Text:   h.Label + " 失败",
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

func wsSection(r *model.Report) []Section {
	s := Section{Title: "WebSocket Upgrade"}
	w := r.Probes.WS
	if !w.Attempted {
		s.Items = append(s.Items, Item{Text: "未启用（--ws 开启）", Level: LDim})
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
		s.Items = append(s.Items, Item{Prefix: "✗", Text: "升级失败", Level: LCrit, Note: w.Err})
		return []Section{s}
	}
	s.Items = append(s.Items, Item{
		Prefix: "•",
		Text:   fmt.Sprintf("HTTP %d，未升级", w.Status),
		Level:  LInfo,
		Note:   w.Note,
	})
	return []Section{s}
}

func sseSection(r *model.Report) []Section {
	s := Section{Title: "SSE 流式保活"}
	x := r.Probes.SSE
	if !x.Attempted {
		s.Items = append(s.Items, Item{Text: "未启用（--sse 开启）", Level: LDim})
		return []Section{s}
	}
	if x.OK {
		s.Items = append(s.Items, Item{
			Prefix: "✓",
			Text:   fmt.Sprintf("收到 %d 个事件，首事件 %.0fms", x.Events, x.FirstEventMs),
			Level:  LOK,
			Note:   fmt.Sprintf("流在 %.0fms 时仍打开", x.AliveAfterMs),
		})
		return []Section{s}
	}
	if x.Err != "" {
		s.Items = append(s.Items, Item{Prefix: "✗", Text: "探测失败", Level: LCrit, Note: x.Err})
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
