// Package diagnose turns a collected Report into actionable findings. Every
// rule is a pure function of the report, so the whole rule engine is unit
// testable without touching the network.
package diagnose

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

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
}

// tunAgentKinds are the daemon kinds that create fake-IP capable TUN devices.
var tunAgentKinds = map[string]bool{
	"clash": true, "mihomo": true, "surge": true, "sing-box": true,
	"shadowrocket": true, "quantumult": true, "loon": true, "stash": true,
	"xray": true, "v2ray": true,
}

// AttributeInterface works out which running daemon owns an interface.
//
// macOS gives no reliable utun owner, so this combines interface addressing
// (fake-IP / CGNAT / WireGuard), route shape and the process list.
func AttributeInterface(iface *model.Interface, route *model.Route, agents []model.Agent, services []string) Attribution {
	if iface == nil {
		return Attribution{Owner: "未知", Confidence: "low", Basis: "没有网卡信息"}
	}
	switch iface.Kind {
	case "loopback":
		return Attribution{Owner: "内核回环", Kind: "loopback", Confidence: "high", Basis: "lo0"}
	case "physical", "wireless-adhoc":
		return Attribution{Owner: "物理网卡", Kind: "physical", Confidence: "high", Basis: iface.Name}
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
		return Attribution{Owner: "未知", Kind: iface.Kind, Confidence: "low", Basis: "无法从地址/名称推断归属"}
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

	basis := basisFor(iface, route, wantsKind, services)
	if len(candidates) == 0 {
		return Attribution{
			Owner:      "未知（未发现匹配的守护进程）",
			Kind:       wantsKind,
			Confidence: "low",
			Basis:      basis,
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

func basisFor(iface *model.Interface, route *model.Route, wants string, services []string) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("网卡 %s kind=%s", iface.Name, iface.Kind))
	if len(iface.IPv4) > 0 {
		parts = append(parts, "addr="+strings.Join(iface.IPv4, ","))
	}
	if route != nil && route.Gateway != "" {
		parts = append(parts, "gateway="+route.Gateway)
	}
	if wants == "fakeip-tun" {
		parts = append(parts, "地址/网关落在 fake-ip 段")
	}
	for _, s := range services {
		lower := strings.ToLower(s)
		if wants == "tailscale" && strings.Contains(lower, "tailscale") {
			parts = append(parts, "系统网络服务含 Tailscale")
		}
		if wants == "fakeip-tun" && (strings.Contains(lower, "shadowrocket") || strings.Contains(lower, "clash") || strings.Contains(lower, "surge")) {
			parts = append(parts, "系统网络服务含 "+s)
		}
	}
	return strings.Join(parts, "；")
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
	var fs []model.Finding

	fs = append(fs, envRules(r, in)...)
	fs = append(fs, agentRules(r, in)...)
	fs = append(fs, dnsRules(r)...)
	fs = append(fs, routeRules(r, in)...)
	fs = append(fs, policyRules(r)...)
	fs = append(fs, portRules(r)...)
	fs = append(fs, tcpRules(r, in)...)
	fs = append(fs, bannerRules(r)...)
	fs = append(fs, tlsRules(r, in)...)
	fs = append(fs, httpRules(r)...)
	fs = append(fs, streamRules(r, in)...)
	fs = append(fs, processRules(r)...)

	sort.SliceStable(fs, func(i, j int) bool { return sevRank(fs[i].Severity) < sevRank(fs[j].Severity) })
	return fs, verdict(fs, r)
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

func verdict(fs []model.Finding, r *model.Report) string {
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
		return fmt.Sprintf("链路存在 %d 个阻断性问题：%s", len(crit), strings.Join(crit, ", "))
	case len(warn) > 0:
		return fmt.Sprintf("链路可用，但有 %d 个风险点：%s", len(warn), strings.Join(warn, ", "))
	default:
		return "链路正常，未发现劫持、冲突或阻断"
	}
}

// ---------------------------------------------------------------- env rules

func envRules(r *model.Report, in Input) []model.Finding {
	var fs []model.Finding
	env := r.Env

	if env.Any() {
		detail := fmt.Sprintf("HTTP_PROXY=%q HTTPS_PROXY=%q ALL_PROXY=%q NO_PROXY=%q（来源变量：%s）",
			env.HTTPProxy, env.HTTPSProxy, env.AllProxy, env.NoProxy, strings.Join(env.SetKeys, ","))
		fs = append(fs, model.Finding{
			Severity: model.SevInfo,
			Code:     "ENV_PROXY_SET",
			Layer:    "env",
			Title:    "环境变量里配置了代理",
			Detail:   detail,
			Action:   "确认这个代理端口确实是当前 TUN/系统代理的入口，否则会形成二次代理",
		})
	} else {
		fs = append(fs, model.Finding{
			Severity: model.SevOK,
			Code:     "ENV_PROXY_NONE",
			Layer:    "env",
			Title:    "环境变量未设置代理",
			Detail:   "HTTP_PROXY / HTTPS_PROXY / ALL_PROXY 均未设置，进程将直连目标",
		})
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
		if netparse.IsLoopbackHost(host) {
			if isListening(r, host, port) {
				continue
			}
			if in.ProxyReachable != nil && in.ProxyReachable[port] {
				// A root-owned listener (Surge / Clash Verge Service Mode) is
				// invisible to a non-root `lsof`, but the port really is open:
				// calling that "dead" was the single most common false positive.
				fs = append(fs, model.Finding{
					Severity: model.SevInfo,
					Code:     "ENV_PROXY_ROOT_LISTENER",
					Layer:    "env",
					Title:    "环境变量代理端口可达（监听进程非特权不可见）",
					Detail: fmt.Sprintf("%s 指向 %s:%d：非特权 lsof 看不到监听者，但 TCP 探活成功。监听进程很可能以 root/system 权限运行（Surge / Clash Verge Service Mode 的常见形态）",
						raw, host, port),
					Action: "无需处理；想看到监听进程请用 sudo 重跑，或用 --pid/--proc 直接检查代理进程",
				})
				continue
			}
			fs = append(fs, model.Finding{
				Severity: model.SevCritical,
				Code:     "ENV_PROXY_DEAD",
				Layer:    "env",
				Title:    "环境变量代理端口不可用",
				Detail: fmt.Sprintf("%s 指向 %s:%d，该端口既没有可见监听者，TCP 探活也被拒绝/超时（可能是代理进程已退出，或被 Fake-IP TUN 吞掉）",
					raw, host, port),
				Action: "重启代理客户端，或从环境变量里移除该代理",
			})
		} else if netparse.IsFakeIPString(host) {
			fs = append(fs, model.Finding{
				Severity: model.SevCritical,
				Code:     "ENV_PROXY_FAKEIP",
				Layer:    "env",
				Title:    "环境变量代理地址本身是 fake-IP",
				Detail:   fmt.Sprintf("%s 的主机部分是 %s，属于 fake-IP 段，连它都会先被 TUN 接管", raw, host),
				Action:   "把代理地址改成 127.0.0.1:<端口> 或真实 IP",
			})
		}
	}

	if env.Any() && !netparse.NoProxyMatches(env.NoProxy, "localhost") {
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "ENV_PROXY_NO_LOCALHOST_BYPASS",
			Layer:    "env",
			Title:    "NO_PROXY 未覆盖 localhost",
			Detail:   fmt.Sprintf("NO_PROXY=%q 不包含 localhost/127.0.0.1，本机服务（MCP server、本地模型、IDE 守护进程）会被送进代理", env.NoProxy),
			Action:   "在 NO_PROXY 里加上 127.0.0.1,localhost,::1",
		})
	}

	if r.SysProxy != nil && r.SysProxy.Any() && env.Any() {
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "ENV_AND_SYSTEM_PROXY",
			Layer:    "env",
			Title:    "系统代理与环境变量代理同时生效",
			Detail: fmt.Sprintf("系统代理 HTTP=%s HTTPS=%s SOCKS=%s；环境变量 %s。两条链路可能指向不同出口，产生双跳或回环",
				r.SysProxy.HTTPAddr, r.SysProxy.HTTPSAddr, r.SysProxy.SOCKSAddr, strings.Join(env.SetKeys, ",")),
			Action: "只保留一条代理链路",
		})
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
	var fs []model.Finding
	if len(r.Agents) == 0 {
		return fs
	}
	kinds := map[string][]string{}
	for _, a := range r.Agents {
		kinds[a.Kind] = append(kinds[a.Kind], fmt.Sprintf("%s(pid %d)", a.Name, a.PID))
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
	fs = append(fs, model.Finding{
		Severity: model.SevInfo,
		Code:     "AGENTS_RUNNING",
		Layer:    "agents",
		Title:    "本机运行中的网络接管类进程",
		Detail:   strings.Join(parts, "；"),
	})

	if len(kinds) > 1 {
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "MULTI_AGENT",
			Layer:    "agents",
			Title:    "多个网络代理/VPN 同时在线",
			Detail:   fmt.Sprintf("检测到 %d 类接管进程（%s）。多张 TUN 同时持有默认路由时，后安装的会静默抢走流量，且非 HTTP 端口最容易被吞", len(kinds), strings.Join(names, ", ")),
			Action:   "排障时先只保留一个代理，逐一验证",
		})
	}

	if in.Attribution.Owner != "" && in.Attribution.Confidence != "low" && in.Attribution.Kind != "physical" && in.Attribution.Kind != "loopback" {
		fs = append(fs, model.Finding{
			Severity: model.SevInfo,
			Code:     "EGRESS_OWNER",
			Layer:    "route",
			Title:    "出口网卡归属",
			Detail:   fmt.Sprintf("%s 归属 %s（pid %d，置信度 %s；依据：%s）", egressName(r), in.Attribution.Owner, in.Attribution.PID, in.Attribution.Confidence, in.Attribution.Basis),
		})
	}
	return fs
}

func egressName(r *model.Report) string {
	if len(r.Routes) > 0 && r.Routes[0].Interface != "" {
		return r.Routes[0].Interface
	}
	return "出口网卡"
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
	var fs []model.Finding
	d := r.DNS
	if d.Skipped {
		fs = append(fs, model.Finding{
			Severity: model.SevInfo,
			Code:     "DNS_SKIPPED",
			Layer:    "dns",
			Title:    "目标已是 IP，无需解析",
			Detail:   d.SkippedReason,
		})
		return fs
	}

	// fake-ip is the *normal* operating mode of a TUN proxy, so it is only a
	// blocking problem when a probe actually ran and failed (never merely
	// because application-layer probing was skipped/unapplicable).
	state := classifyL7(r)

	if d.FakeIP {
		sev := model.SevWarn
		action := "确认这是有意的 fake-ip TUN 模式；若非预期，请在代理客户端里关闭 TUN / fake-ip"
		detail := fmt.Sprintf("%s 解析到 %s（%s）", d.Host, strings.Join(d.SystemIPs, ", "), d.FakeIPReason)
		switch state {
		case l7Healthy:
			detail += "；但应用层已打通，说明代理确实把这条连接转发到了真实服务器"
		case l7Failed:
			if d.Hijacked {
				sev = model.SevCritical
				action = "fake-ip 与真实解析不一致，且应用层没有响应：优先怀疑目标不可达，或非 HTTP 端口（SSH/数据库）被 TUN 吞掉"
			}
		case l7Unprobed:
			detail += "；当前未执行应用层探测，真实远端连通性尚未在应用层验证"
			action = "确认这是有意的 fake-ip TUN 模式；如需验证端到端连通性，请启用对应应用层探针或对比同域名 443 端口"
		}
		fs = append(fs, model.Finding{
			Severity: sev,
			Code:     "DNS_FAKEIP",
			Layer:    "dns",
			Title:    "DNS 返回 fake-IP",
			Detail:   detail,
			Action:   action,
		})
	}
	if d.Hijacked {
		sev := model.SevWarn
		detail := d.HijackReason
		switch state {
		case l7Healthy:
			detail += "；应用层仍然打通，劫持目前没有造成实际故障"
		case l7Failed:
			sev = model.SevCritical
		case l7Unprobed:
			if d.FakeIP {
				detail += "；当前未执行应用层探测，尚不能判定该 fake-IP 劫持是否造成阻断"
			} else {
				sev = model.SevCritical
			}
		}
		fs = append(fs, model.Finding{
			Severity: sev,
			Code:     "DNS_HIJACKED",
			Layer:    "dns",
			Title:    "DNS 解析被劫持",
			Detail:   detail,
			Action:   "对比 DoH 参考答案；若仅系统解析是 fake-IP，则劫持发生在本地代理而非网络",
		})
	}
	if len(d.ReferenceIPs) == 0 && !d.Skipped {
		fs = append(fs, model.Finding{
			Severity: model.SevInfo,
			Code:     "DNS_NO_REFERENCE",
			Layer:    "dns",
			Title:    "未能取得 DoH 参考答案",
			Detail:   "所有 DoH 端点都失败，无法判定解析是否被污染（可能是本机封锁了 1.1.1.1/8.8.8.8:443，或网络需要代理才能出网）",
			Action:   "可加 --no-doh 关闭，或用 --doh 指定可达的 DoH 端点",
		})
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
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "DNS_UDP_INTERCEPTED",
			Layer:    "dns",
			Title:    "直连公共 DNS 的 UDP 53 也被改写",
			Detail:   fmt.Sprintf("对 %d 个上游 nameserver 直接发 UDP 53 查询，全部返回 fake-IP，说明劫持发生在网络层（TUN 透明拦截），而不是 resolver 配置", udpTotal),
			Action:   "这是透明代理的正常表现；但意味着任何绕过 TUN 的工具都会拿到错误地址",
		})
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
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "DNS_DUALSTACK_SPLIT",
			Layer:    "dns",
			Title:    "DNS 同时返回 fake-IPv4 与真实公网 IPv6",
			Detail: fmt.Sprintf("%s 的 A 记录是 fake-IP %s，而 AAAA 记录是真实公网地址 %s。优先 IPv6 的客户端会绕过代理 TUN 直连，典型表现是超时、被阻断或出口 IP 与预期不符",
				d.Host, strings.Join(fakeV4, ", "), strings.Join(realV6, ", ")),
			Action: "在代理客户端里开启 IPv6 接管 / IPv6 fake-ip 段，或为该域名配置固定规则；否则为客户端关闭 IPv6 优先",
		})
	}
	return fs
}

// -------------------------------------------------------------- route rules

func routeRules(r *model.Report, in Input) []model.Finding {
	var fs []model.Finding
	if len(r.Routes) == 0 {
		return fs
	}
	rt := r.Routes[0]
	if rt.Err != "" {
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "ROUTE_QUERY_FAILED",
			Layer:    "route",
			Title:    "路由查询失败",
			Detail:   rt.Err,
		})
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
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "ROUTE_CATCHALL_TUN",
			Layer:    "route",
			Title:    "存在全流量接管路由",
			Detail: fmt.Sprintf("路由表里有 %d 条聚合路由（最短 /%d）把公网地址空间指向隧道设备 %s——代理客户端用这种方式抢走默认路由。目标 %s 当前命中 %s，出接口 %s",
				len(catchAll), maxPrefix, strings.Join(names, ","), rt.Queried, hit, rt.Interface),
			Action: "若只想让浏览器走代理，请在代理客户端里改用规则模式而不是 TUN 全局接管",
		})
	}

	if netparse.IsFakeIPString(rt.Gateway) {
		fs = append(fs, model.Finding{
			Severity: model.SevInfo,
			Code:     "ROUTE_GATEWAY_FAKEIP",
			Layer:    "route",
			Title:    "下一跳网关是 fake-IP 地址",
			Detail:   fmt.Sprintf("route get %s 的网关是 %s（fake-IP 段），这是 TUN 设备的典型形态", rt.Queried, rt.Gateway),
		})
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
		desc := fmt.Sprintf("%d: from %s", rule.Priority, orAll(rule.From))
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
	return []model.Finding{{
		Severity: model.SevInfo,
		Code:     "POLICY_ROUTING",
		Layer:    "route",
		Title:    "检测到非默认策略路由（ip rule）",
		Detail: fmt.Sprintf("%d 条非默认 ip rule：%s。Tailscale（table 52）与 Clash/mihomo（fwmark → TUN 表）都用策略路由把流量导进各自的表",
			len(custom), strings.Join(parts, "；")),
		Action: "排障时先确认每张表属于哪个客户端；两条策略路由叠加时，后生效的会静默抢走流量",
	}}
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
	return []model.Finding{{
		Severity: model.SevWarn,
		Code:     "PORT_NONHTTP_ON_TUN",
		Layer:    "route",
		Title:    "非 HTTP 端口正经过 fake-IP TUN",
		Detail: fmt.Sprintf("目标端口 %d 不是 HTTP/HTTPS 常用端口，而 %s 的流量已经被 %s 接管（%s 是 fake-IP）。绝大多数代理客户端只对 80/443 做完整的转发与规则匹配，其它端口可能被本地应答后直接丢弃",
			port, r.Target.Host, rt.Interface, r.DNS.SystemIPs),
		Action: "用 `--port 443` 对比同一域名的 HTTPS：若 443 正常而该端口卡住，就是 TUN 吞端口；为该端口加 DIRECT 规则即可绕过",
	}}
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
	var fs []model.Finding
	proxyOK := envProxyPathOK(r)
	for _, t := range r.Probes.TCP {
		if !t.OK {
			if t.Mode == "direct" && proxyOK {
				fs = append(fs, model.Finding{
					Severity: model.SevInfo,
					Code:     "TCP_DIRECT_BLOCKED_PROXY_OK",
					Layer:    "tcp",
					Title:    "直连 TCP 被阻断（预期内：经环境变量代理出网）",
					Detail: fmt.Sprintf("直连 %s:%d 失败：%s；但经环境变量代理的链路（TCP 隧道 + TLS/HTTP）已经打通，这是纯代理出网环境的正常形态",
						r.Target.Host, r.Target.Port, t.Err),
					Action: "无需处理；若确实需要直连，请检查代理客户端的 DIRECT 规则与本机防火墙",
				})
				continue
			}
			fs = append(fs, model.Finding{
				Severity: model.SevCritical,
				Code:     "TCP_FAIL",
				Layer:    "tcp",
				Title:    fmt.Sprintf("TCP 握手失败（%s）", t.Mode),
				Detail:   fmt.Sprintf("连接 %s:%d 失败：%s", r.Target.Host, r.Target.Port, t.Err),
				Action:   "确认目标端口、代理规则与防火墙策略",
			})
			continue
		}
		if t.LocalAgent {
			fs = append(fs, model.Finding{
				Severity: model.SevWarn,
				Code:     "TCP_ANSWERED_LOCALLY",
				Layer:    "tcp",
				Title:    "TCP 握手由本地 TUN/代理应答",
				Detail: fmt.Sprintf("目标地址 %s 是 fake-IP，%s 握手的 SYN 由本机 utun/代理直接应答（%.1fms），真实远端是否可达尚未验证",
					t.RemoteIP, t.Mode, t.DurationMs),
				Action: "TCP 成功不代表链路通；必须继续看应用层（banner / TLS / HTTP）",
			})
		}
		if t.Mode == "proxy" {
			fs = append(fs, model.Finding{
				Severity: model.SevInfo,
				Code:     "TCP_VIA_ENV_PROXY",
				Layer:    "tcp",
				Title:    "经环境变量代理建连成功",
				Detail:   fmt.Sprintf("通过 %s (%s) 建立到 %s:%d 的隧道，耗时 %.1fms", t.ViaProxy, t.ProxyKind, r.Target.Host, r.Target.Port, t.DurationMs),
			})
		}
	}
	return fs
}

// ------------------------------------------------------------- banner rules

func bannerRules(r *model.Report) []model.Finding {
	b := r.Probes.Banner
	if !b.Attempted {
		if b.SkippedReason != "" {
			return []model.Finding{{
				Severity: model.SevInfo,
				Code:     "L7_BANNER_SKIPPED",
				Layer:    "l7",
				Title:    "跳过应用层首包读取",
				Detail:   b.SkippedReason,
			}}
		}
		return nil
	}
	port := r.Target.Port
	if b.OK {
		return []model.Finding{{
			Severity: model.SevOK,
			Code:     "L7_BANNER_OK",
			Layer:    "l7",
			Title:    "应用层有响应",
			Detail:   fmt.Sprintf("端口 %d 返回 %d 字节：%q", port, b.Bytes, b.Preview),
		}}
	}
	if isTimeoutErr(b.Err) {
		return []model.Finding{{
			Severity: model.SevCritical,
			Code:     "L7_SWALLOWED",
			Layer:    "l7",
			Title:    "TCP 建立后应用层无响应（连接被吞）",
			Detail: fmt.Sprintf("端口 %d 握手成功但 %.0fms 内没有任何应用层数据：%s。这是 Fake-IP TUN / 本地代理接管非 HTTP 端口的典型症状——代理只做了 TCP 应答，没有把流量真正转发出去",
				port, b.DurationMs, b.Err),
			Action: "在代理客户端里把该端口/该域名加入 DIRECT 规则，或改用不接管 TUN 的模式；也可用 --port 443 对比同域名的 HTTPS 是否正常",
		}}
	}
	return []model.Finding{{
		Severity: model.SevCritical,
		Code:     "L7_BANNER_FAIL",
		Layer:    "l7",
		Title:    "应用层读取失败",
		Detail:   fmt.Sprintf("端口 %d：%s", port, b.Err),
	}}
}

func isTimeoutErr(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "timeout") || strings.Contains(l, "timed out") || strings.Contains(l, "deadline")
}

// ---------------------------------------------------------------- tls rules

func tlsRules(r *model.Report, in Input) []model.Finding {
	var fs []model.Finding
	t := r.Probes.TLS
	viaProxy := r.Probes.TLSViaProxy

	// A handshake through the environment proxy is reported on its own so a
	// proxy-only environment still shows the remote certificate / MITM state.
	if viaProxy != nil && viaProxy.Attempted {
		if viaProxy.OK {
			fs = append(fs, tlsOutcomeFindings(*viaProxy, "TLS_VIA_PROXY_", "经环境变量代理 ")...)
		} else {
			fs = append(fs, model.Finding{
				Severity: model.SevWarn,
				Code:     "TLS_VIA_PROXY_FAIL",
				Layer:    "tls",
				Title:    "经环境变量代理的 TLS 握手失败",
				Detail:   viaProxy.Err,
				Action:   "代理隧道已建立但握手失败：检查代理是否对该域名做了 MITM/拦截规则，或目标本身不可达",
			})
		}
	}

	if !t.Attempted {
		if t.SkippedReason != "" {
			fs = append(fs, model.Finding{
				Severity: model.SevInfo,
				Code:     "TLS_SKIPPED",
				Layer:    "tls",
				Title:    "跳过 TLS 探测",
				Detail:   t.SkippedReason,
			})
		}
		return fs
	}
	if !t.OK {
		if envProxyPathOK(r) {
			fs = append(fs, model.Finding{
				Severity: model.SevInfo,
				Code:     "TLS_DIRECT_BLOCKED_PROXY_OK",
				Layer:    "tls",
				Title:    "直连 TLS 握手失败（预期内：经环境变量代理出网）",
				Detail:   fmt.Sprintf("直连握手失败：%s；经环境变量代理的链路已打通，证书/MITM 状态请看 TLS_VIA_PROXY_* 项", t.Err),
			})
			return fs
		}
		fs = append(fs, model.Finding{
			Severity: model.SevCritical,
			Code:     "TLS_FAIL",
			Layer:    "tls",
			Title:    "TLS 握手失败",
			Detail:   t.Err,
			Action:   "若 TCP 正常而 TLS 失败，多半是被中间设备 reset 或 SNI 被阻断",
		})
		return fs
	}
	fs = append(fs, tlsOutcomeFindings(t, "TLS_", "")...)
	return fs
}

// tlsOutcomeFindings classifies a successful handshake. codePrefix lets the
// direct and the via-proxy handshake carry distinct finding codes.
func tlsOutcomeFindings(t model.TLSResult, codePrefix, titlePrefix string) []model.Finding {
	switch {
	case t.MITMSuspect:
		return []model.Finding{{
			Severity: model.SevCritical,
			Code:     codePrefix + "MITM",
			Layer:    "tls",
			Title:    titlePrefix + "TLS 疑似被中间人拦截",
			Detail:   fmt.Sprintf("%s；证书 Subject=%s Issuer=%s", t.MITMReason, t.LeafSubject, t.LeafIssuer),
			Action:   "确认是否安装了抓包/企业防火墙证书；AI API 的密钥会经过这台中间设备",
		}}
	case t.Verified:
		return []model.Finding{{
			Severity: model.SevOK,
			Code:     codePrefix + "OK",
			Layer:    "tls",
			Title:    titlePrefix + "TLS 握手正常",
			Detail:   fmt.Sprintf("%s %s ALPN=%s Issuer=%s", t.Version, t.CipherSuite, t.ALPN, t.LeafIssuer),
		}}
	default:
		return []model.Finding{{
			Severity: model.SevWarn,
			Code:     codePrefix + "UNVERIFIED",
			Layer:    "tls",
			Title:    titlePrefix + "TLS 握手成功但证书链无法验证",
			Detail:   fmt.Sprintf("Subject=%s Issuer=%s；%s", t.LeafSubject, t.LeafIssuer, t.VerifyErr),
		}}
	}
}

// --------------------------------------------------------------- http rules

func httpRules(r *model.Report) []model.Finding {
	var fs []model.Finding
	proxyOK := envProxyPathOK(r)
	for _, h := range r.Probes.HTTP {
		if h.SkippedReason != "" {
			fs = append(fs, model.Finding{
				Severity: model.SevInfo,
				Code:     "HTTP_SKIPPED",
				Layer:    "http",
				Title:    fmt.Sprintf("跳过 HTTP 探测（%s）", h.Label),
				Detail:   h.SkippedReason,
			})
			continue
		}
		if !h.OK {
			if h.Mode == "direct" && proxyOK {
				fs = append(fs, model.Finding{
					Severity: model.SevInfo,
					Code:     "HTTP_DIRECT_BLOCKED_PROXY_OK",
					Layer:    "http",
					Title:    fmt.Sprintf("直连 HTTP 失败（%s，预期内：经环境变量代理出网）", h.Label),
					Detail:   fmt.Sprintf("%s；经环境变量代理的请求已经成功，直连失败属于代理出网环境的正常形态", h.Err),
				})
				continue
			}
			fs = append(fs, model.Finding{
				Severity: model.SevCritical,
				Code:     "HTTP_FAIL",
				Layer:    "http",
				Title:    fmt.Sprintf("HTTP 请求失败（%s）", h.Label),
				Detail:   h.Err,
			})
			continue
		}
		switch {
		case h.Status == 401 || h.Status == 403:
			fs = append(fs, model.Finding{
				Severity: model.SevOK,
				Code:     "HTTP_AUTH_REQUIRED",
				Layer:    "http",
				Title:    fmt.Sprintf("HTTP 可达（%s，需要鉴权）", h.Label),
				Detail:   fmt.Sprintf("%s %d %s，proto=%s server=%s —— 链路在应用层是通的，缺的是 API Key 而不是网络", h.Label, h.Status, h.StatusText, h.Proto, h.Server),
			})
		case h.Status >= 500:
			fs = append(fs, model.Finding{
				Severity: model.SevWarn,
				Code:     "HTTP_5XX",
				Layer:    "http",
				Title:    fmt.Sprintf("服务端 5xx（%s）", h.Label),
				Detail:   fmt.Sprintf("%s %d %s server=%s", h.Label, h.Status, h.StatusText, h.Server),
			})
		case h.Status >= 400:
			fs = append(fs, model.Finding{
				Severity: model.SevInfo,
				Code:     "HTTP_4XX",
				Layer:    "http",
				Title:    fmt.Sprintf("HTTP %d（%s）", h.Status, h.Label),
				Detail:   fmt.Sprintf("%s %d %s proto=%s", h.Label, h.Status, h.StatusText, h.Proto),
			})
		default:
			fs = append(fs, model.Finding{
				Severity: model.SevOK,
				Code:     "HTTP_OK",
				Layer:    "http",
				Title:    fmt.Sprintf("HTTP 正常（%s）", h.Label),
				Detail:   fmt.Sprintf("%s %d %s proto=%s server=%s", h.Label, h.Status, h.StatusText, h.Proto, h.Server),
			})
		}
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
	var fs []model.Finding
	if in.EnableWS {
		w := r.Probes.WS
		switch {
		case !w.Attempted:
		case w.OK:
			fs = append(fs, model.Finding{
				Severity: model.SevOK,
				Code:     "WS_OK",
				Layer:    "ws",
				Title:    "WebSocket 升级成功",
				Detail:   fmt.Sprintf("path=%s 101 Switching Protocols，Sec-WebSocket-Accept 校验通过；%s", w.Path, w.Note),
			})
		case wsNotOfferedStatus(w.Status):
			fs = append(fs, model.Finding{
				Severity: model.SevInfo,
				Code:     "WS_NOT_OFFERED",
				Layer:    "ws",
				Title:    "该路径不提供 WebSocket",
				Detail:   fmt.Sprintf("path=%s 返回 HTTP %d（%s）。链路本身已打通；如需验证 WS 请用 --ws-path 指定真实端点", w.Path, w.Status, w.Note),
			})
		default:
			fs = append(fs, model.Finding{
				Severity: model.SevWarn,
				Code:     "WS_FAIL",
				Layer:    "ws",
				Title:    "WebSocket 升级失败",
				Detail:   fmt.Sprintf("path=%s status=%d %s %s", w.Path, w.Status, w.Note, w.Err),
				Action:   "IDE Agent / MCP 长连接断流时优先查这一层",
			})
		}
	}
	if in.EnableSSE {
		s := r.Probes.SSE
		switch {
		case !s.Attempted:
		case s.OK:
			fs = append(fs, model.Finding{
				Severity: model.SevOK,
				Code:     "SSE_OK",
				Layer:    "sse",
				Title:    "SSE 流可用",
				Detail:   fmt.Sprintf("path=%s 收到 %d 个事件，首事件 %.0fms，流在 %.0fms 时仍打开", s.Path, s.Events, s.FirstEventMs, s.AliveAfterMs),
			})
		case s.Status >= 400:
			fs = append(fs, model.Finding{
				Severity: model.SevInfo,
				Code:     "SSE_NOT_OFFERED",
				Layer:    "sse",
				Title:    "该路径不提供 SSE",
				Detail:   fmt.Sprintf("path=%s 返回 HTTP %d（%s）。链路本身已打通；如需验证流式请用 --sse-path 指定真实端点", s.Path, s.Status, s.Note),
			})
		default:
			fs = append(fs, model.Finding{
				Severity: model.SevWarn,
				Code:     "SSE_FAIL",
				Layer:    "sse",
				Title:    "SSE 流探测失败",
				Detail:   fmt.Sprintf("path=%s status=%d content-type=%s %s %s", s.Path, s.Status, s.ContentType, s.Note, s.Err),
				Action:   "流式响应被截断/首字节延迟过高时，检查代理是否缓冲了响应体",
			})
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
	var fs []model.Finding
	if p.Err != "" {
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "PROC_INSPECT_FAILED",
			Layer:    "process",
			Title:    "无法读取进程套接字",
			Detail:   p.Err,
			Action:   "目标进程是 root 启动的，用 sudo 重跑可以拿到完整视图",
		})
		return fs
	}
	if len(p.Sockets) == 0 {
		fs = append(fs, model.Finding{
			Severity: model.SevInfo,
			Code:     "PROC_NO_SOCKETS",
			Layer:    "process",
			Title:    "进程当前没有网络连接",
			Detail:   fmt.Sprintf("pid %v 没有打开任何 TCP/UDP 套接字", p.PIDs),
		})
		return fs
	}

	var fake, cgnat, loop, pub int
	for _, s := range p.Sockets {
		if s.RemoteAddr == "" {
			continue
		}
		switch netparse.ClassifyString(s.RemoteAddr).Category {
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
		title := "该进程有出站连接落在 fake-IP 上"
		if fake == total {
			title = "该进程的出站连接全部落在 fake-IP 上"
		}
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "PROC_TRAFFIC_FAKEIP",
			Layer:    "process",
			Title:    title,
			Detail:   fmt.Sprintf("%d/%d 条连接的对端是 fake-IP 地址，说明流量被 TUN 接管；一旦代理规则不覆盖该端口，连接就会静默挂死", fake, total),
			Action:   "在代理客户端里为该进程/端口配置 DIRECT 或专用规则",
		})
	}
	if cgnat > 0 {
		fs = append(fs, model.Finding{
			Severity: model.SevInfo,
			Code:     "PROC_TRAFFIC_TAILSCALE",
			Layer:    "process",
			Title:    "该进程有 Tailscale/overlay 连接",
			Detail:   fmt.Sprintf("%d 条连接的对端在 100.64.0.0/10 段", cgnat),
		})
	}
	if pub > 0 && fake > 0 {
		fs = append(fs, model.Finding{
			Severity: model.SevWarn,
			Code:     "PROC_SPLIT_PATH",
			Layer:    "process",
			Title:    "同一进程同时走真实 IP 和 fake-IP",
			Detail:   fmt.Sprintf("真实公网 %d 条、fake-IP %d 条。分流规则不一致时，调试会出现「一半请求正常、一半超时」的诡异现象", pub, fake),
		})
	}
	return fs
}

// Helper for tests and callers that need a printable host:port.
func HostPort(host string, port int) string {
	return netparse.JoinHostPort(host, port)
}
