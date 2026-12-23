// Package cli wires the collectors, probes, rules and renderers together.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/linuxparse"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
	"github.com/Triple-Z/netpath-doctor/internal/platform"
	"github.com/Triple-Z/netpath-doctor/internal/probe"
	"github.com/Triple-Z/netpath-doctor/internal/render"
)

// Version is stamped at build time.
var Version = "0.1.0"

// Options is the parsed command line.
type Options struct {
	Target      string
	PID         int
	Proc        string
	Port        int
	Path        string
	JSON        bool
	NoColor     bool
	Timeout     time.Duration
	WS          bool
	WSPath      string
	SSE         bool
	SSEPath     string
	Hold        time.Duration
	NoDoH       bool
	DoH         string
	NoUDP       bool
	NoHTTP      bool
	NoTLS       bool
	ForceTLS    bool
	Insecure    bool
	Verbose     bool
	ShowVersion bool
	FakeIPRange string
	MaxIPs      int
	Redact      bool
}

// tlsPorts are the ports we assume speak TLS when no scheme is given.
var tlsPorts = map[int]bool{443: true, 8443: true, 9443: true, 4443: true, 4433: true, 853: true, 993: true, 995: true, 465: true}

// plainHTTPPorts are ports assumed to speak plaintext HTTP when no scheme is given.
var plainHTTPPorts = map[int]bool{80: true, 8000: true, 8008: true, 8080: true, 8888: true}

// nonHTTPTLSPorts are TLS ports that do not speak HTTP unless an explicit
// http/https/ws/wss scheme was requested.
var nonHTTPTLSPorts = map[int]bool{853: true, 993: true, 995: true, 465: true}

// Run is the entry point used by main.
func Run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "netpath-doctor:", err)
		return 2
	}
	if opts.ShowVersion {
		fmt.Fprintf(stdout, "netpath-doctor %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return 0
	}

	report, attr, err := Diagnose(context.Background(), opts)
	if err != nil {
		fmt.Fprintln(stderr, "netpath-doctor:", err)
		return 1
	}

	applyRedaction(report, &attr, opts)

	if opts.JSON {
		b, err := render.JSON(report, attr)
		if err != nil {
			fmt.Fprintln(stderr, "netpath-doctor: json:", err)
			return 1
		}
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	fmt.Fprint(stdout, render.Render(report, attr, render.Options{Color: !opts.NoColor && isTTY(stdout)}))
	return 0
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

func parseFlags(args []string, stderr io.Writer) (*Options, error) {
	fs := flag.NewFlagSet("netpath-doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := &Options{}

	fs.IntVar(&o.PID, "pid", 0, "inspect the sockets of a running process instead of a target")
	fs.StringVar(&o.Proc, "proc", "", "inspect every process whose command line contains this name")
	fs.IntVar(&o.Port, "port", 0, "target port (default 443, or taken from host:port / URL)")
	fs.StringVar(&o.Path, "path", "/", "HTTP path used for the HTTP / WS / SSE probes")
	fs.BoolVar(&o.JSON, "json", false, "emit machine-readable JSON")
	fs.BoolVar(&o.NoColor, "no-color", false, "disable ANSI colour")
	fs.DurationVar(&o.Timeout, "timeout", 8*time.Second, "per-layer timeout")
	fs.BoolVar(&o.WS, "ws", false, "probe a WebSocket upgrade")
	fs.StringVar(&o.WSPath, "ws-path", "/", "path used by the WebSocket probe")
	fs.BoolVar(&o.SSE, "sse", false, "probe a server-sent-events stream")
	fs.StringVar(&o.SSEPath, "sse-path", "/", "path used by the SSE probe")
	fs.DurationVar(&o.Hold, "sse-hold", 2*time.Second, "how long to hold an SSE stream open")
	fs.BoolVar(&o.NoDoH, "no-doh", false, "skip the authenticated DoH reference lookup")
	fs.StringVar(&o.DoH, "doh", "", "custom DoH endpoint, e.g. https://1.1.1.1/dns-query (repeatable via comma)")
	fs.BoolVar(&o.NoUDP, "no-udp", false, "skip raw UDP queries to the configured nameservers")
	fs.BoolVar(&o.NoHTTP, "no-http", false, "skip the HTTP/1.1 and HTTP/2 probes")
	fs.BoolVar(&o.NoTLS, "no-tls", false, "force plain-text probing even on a TLS port")
	fs.BoolVar(&o.ForceTLS, "tls", false, "force a TLS probe even on a non-standard port")
	fs.BoolVar(&o.Insecure, "insecure", false, "skip TLS certificate verification for the probes")
	fs.BoolVar(&o.Verbose, "v", false, "verbose output")
	fs.BoolVar(&o.ShowVersion, "version", false, "print the version and exit")
	fs.StringVar(&o.FakeIPRange, "fakeip-range", "", "extra CIDR to treat as fake-IP (comma separated)")
	fs.IntVar(&o.MaxIPs, "max-ips", 2, "how many resolved addresses to trace")
	registerRedactFlags(fs, o)

	fs.Usage = func() {
		fmt.Fprintf(stderr, `netpath-doctor — 多代理共存下的 AI 工具链网络诊断器

用法:
  netpath-doctor [flags] <domain | host:port | url>
  netpath-doctor --pid <pid>
  netpath-doctor --proc <name>

示例:
  netpath-doctor api.anthropic.com
  netpath-doctor github.com:22
  netpath-doctor --ws --sse https://api.openai.com/v1
  netpath-doctor --json api.anthropic.com
  netpath-doctor --proc opencode

Flags:
`)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	rest := fs.Args()
	if !o.ShowVersion && o.PID == 0 && o.Proc == "" && len(rest) == 0 {
		fs.Usage()
		return nil, errors.New("需要一个目标（域名 / host:port / URL），或使用 --pid / --proc")
	}
	if len(rest) > 0 {
		o.Target = rest[0]
	}
	return o, nil
}

// ParseTarget normalises the CLI argument into a Target.
func ParseTarget(raw string, portFlag int, pathFlag string) (model.Target, error) {
	t := model.Target{Raw: raw, Path: pathFlag}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return t, errors.New("empty target")
	}

	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return t, fmt.Errorf("无法解析 URL %q: %w", raw, err)
		}
		t.Scheme = u.Scheme
		t.Host = u.Hostname()
		t.Port = portOf(u)
		if u.Path != "" {
			t.Path = u.Path
		}
		if t.Port == 0 {
			t.Port = defaultPort(u.Scheme, portFlag)
		}
		t.IsIP = net.ParseIP(t.Host) != nil
		return t, nil
	}

	host := raw
	port := 0
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	} else if strings.Count(raw, ":") == 1 {
		// "github.com:22" without a valid port still needs a clear error.
		if i := strings.LastIndex(raw, ":"); i > 0 {
			if n, err := strconv.Atoi(raw[i+1:]); err == nil {
				host = raw[:i]
				port = n
			}
		}
	}
	t.Host = strings.Trim(host, "[]")
	t.IsIP = net.ParseIP(t.Host) != nil
	if port == 0 {
		port = portFlag
	}
	if port == 0 {
		port = 443
	}
	t.Port = port
	if t.Scheme == "" {
		if tlsPorts[port] {
			t.Scheme = "https"
		} else {
			t.Scheme = "tcp"
		}
	}
	return t, nil
}

func portOf(u *url.URL) int {
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	return 0
}

func defaultPort(scheme string, portFlag int) int {
	if portFlag != 0 {
		return portFlag
	}
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	default:
		return 443
	}
}

// Diagnose runs the whole pipeline and returns the report plus the egress
// attribution.
func Diagnose(ctx context.Context, opts *Options) (*model.Report, diagnose.Attribution, error) {
	start := time.Now()

	if opts.FakeIPRange != "" {
		for _, cidr := range strings.Split(opts.FakeIPRange, ",") {
			cidr = strings.TrimSpace(cidr)
			if cidr == "" {
				continue
			}
			if err := netparse.AddFakeIPRange(cidr, "user supplied --fakeip-range"); err != nil {
				return nil, diagnose.Attribution{}, err
			}
		}
	}

	col := platform.New()
	rep := &model.Report{
		Tool:        "netpath-doctor",
		Version:     Version,
		GeneratedAt: time.Now(),
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		Mode:        "target",
	}
	rep.Env = netparse.EnvProxyFrom(os.LookupEnv)

	var attr diagnose.Attribution
	if opts.PID != 0 || opts.Proc != "" {
		rep.Mode = "pid"
		if opts.Proc != "" {
			rep.Mode = "proc"
		}
		if err := runProcessMode(ctx, col, rep, opts); err != nil {
			return nil, diagnose.Attribution{}, err
		}
	} else {
		t, err := ParseTarget(opts.Target, opts.Port, opts.Path)
		if err != nil {
			return nil, diagnose.Attribution{}, err
		}
		rep.Target = t
		attr, err = runTargetMode(ctx, col, rep, opts)
		if err != nil {
			return nil, diagnose.Attribution{}, err
		}
	}

	rep.DurationMs = float64(time.Since(start).Microseconds()) / 1000.0
	return rep, attr, nil
}

func collectEnvironment(ctx context.Context, col platform.Collector, rep *model.Report) {
	if cfg, err := col.DNSConfig(ctx); err == nil {
		rep.DNSConfig = cfg
	}
	if sp, err := col.SystemProxy(ctx); err == nil {
		rep.SysProxy = sp
	}
	if agents, err := col.Agents(ctx); err == nil {
		rep.Agents = agents
	}
	if ls, err := col.Listeners(ctx); err == nil {
		rep.Listeners = ls
	}
	collectIPRules(ctx, col, rep)
}

// ipRulesCollector is implemented by the Linux collector only; other platforms
// have no policy-routing concept, so the assertion simply yields nothing.
type ipRulesCollector interface {
	IPRules(ctx context.Context) []linuxparse.IPRule
}

// collectIPRules wires the (previously unused) `ip rule list` collector into
// the report so the diagnose layer can explain policy routing.
func collectIPRules(ctx context.Context, col platform.Collector, rep *model.Report) {
	irc, ok := col.(ipRulesCollector)
	if !ok {
		return
	}
	for _, r := range irc.IPRules(ctx) {
		rep.IPRules = append(rep.IPRules, model.IPRule{
			Priority: r.Priority,
			From:     r.From,
			To:       r.To,
			Table:    r.Table,
			Action:   r.Action,
			Raw:      r.Raw,
		})
	}
}

// proxyReachTimeout bounds the liveness dial against a configured environment
// proxy. It must stay short: it only answers "is something listening on this
// loopback port", which a root-owned listener answers in well under a
// millisecond when it is alive.
const proxyReachTimeout = 300 * time.Millisecond

// probeProxyReachability dials every configured environment proxy endpoint once
// and reports per port whether the TCP connect succeeded.
//
// A non-root `lsof` cannot see a root-owned listener (Surge / Clash Verge
// Service Mode), so "lsof shows no listener" alone must never be enough to call
// a proxy dead — the port has to be proven unreachable by an actual connect.
func probeProxyReachability(ctx context.Context, env model.EnvProxy, timeout time.Duration) map[int]bool {
	out := map[int]bool{}
	seen := map[string]bool{}
	for _, raw := range []string{env.HTTPProxy, env.HTTPSProxy, env.AllProxy} {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		host, port := netparse.ProxyHostPort(raw)
		if host == "" || port == 0 {
			continue
		}
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		if seen[addr] {
			continue
		}
		seen[addr] = true
		cctx, cancel := context.WithTimeout(ctx, timeout)
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(cctx, "tcp", addr)
		cancel()
		if err == nil {
			_ = conn.Close()
			out[port] = true
			continue
		}
		// Two endpoints can share a port; a single live one is enough to call
		// the port reachable.
		if _, ok := out[port]; !ok {
			out[port] = false
		}
	}
	return out
}

func runTargetMode(ctx context.Context, col platform.Collector, rep *model.Report, opts *Options) (diagnose.Attribution, error) {
	collectEnvironment(ctx, col, rep)
	t := rep.Target

	// --- DNS -------------------------------------------------------------
	dohEps := probe.DefaultDoHEndpoints
	if opts.DoH != "" {
		dohEps = nil
		for _, raw := range strings.Split(opts.DoH, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			ep, err := dohEndpointFromURL(raw)
			if err != nil {
				return diagnose.Attribution{}, err
			}
			dohEps = append(dohEps, ep)
		}
	}
	var nameservers []string
	if rep.DNSConfig != nil {
		nameservers = rep.DNSConfig.DefaultNameservers()
	}
	rep.DNS = probe.RunDNS(ctx, probe.DNSOptions{
		Host:        t.Host,
		Nameservers: nameservers,
		Timeout:     opts.Timeout,
		DoH:         dohEps,
		EnableUDP:   !opts.NoUDP,
		EnableDoH:   !opts.NoDoH,
	}, col.SystemResolve)

	// --- route / interface ----------------------------------------------
	traceIPs := rep.DNS.SystemIPs
	if len(traceIPs) == 0 {
		traceIPs = rep.DNS.ReferenceIPs
	}
	if len(traceIPs) > opts.MaxIPs {
		traceIPs = traceIPs[:opts.MaxIPs]
	}
	for _, s := range traceIPs {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		rt, err := col.RouteTo(ctx, ip)
		if rt == nil {
			rt = &model.Route{Queried: s, Err: errString(err)}
		}
		rep.Routes = append(rep.Routes, *rt)
		if rt.Interface == "" {
			continue
		}
		if hasInterface(rep.Interfaces, rt.Interface) {
			continue
		}
		if ifc, err := col.Interface(ctx, rt.Interface); err == nil && ifc != nil {
			rep.Interfaces = append(rep.Interfaces, *ifc)
		}
	}

	var routeTable []platform.RouteTableEntry
	if rows, err := col.RouteTable(ctx); err == nil {
		routeTable = rows
	}
	services := col.NetworkServices(ctx)

	var egressIface *model.Interface
	var egressRoute *model.Route
	if len(rep.Interfaces) > 0 {
		egressIface = &rep.Interfaces[0]
	}
	if len(rep.Routes) > 0 {
		egressRoute = &rep.Routes[0]
	}
	attr := diagnose.AttributeInterface(egressIface, egressRoute, rep.Agents, services)

	// --- probes ----------------------------------------------------------
	primaryIP := ""
	if len(traceIPs) > 0 {
		primaryIP = traceIPs[0]
	}

	directTCP := probe.DialTCP(ctx, probe.TCPOptions{
		Host: t.Host, Port: t.Port, IP: primaryIP, Timeout: opts.Timeout,
	})
	rep.Probes.TCP = append(rep.Probes.TCP, directTCP)

	proxyURL, proxyKey := rep.Env.Effective(schemeForProbe(t))
	proxyTCPOK := false
	if proxyURL != "" {
		viaProxy := probe.DialTCP(ctx, probe.TCPOptions{
			Host: t.Host, Port: t.Port, Timeout: opts.Timeout, Proxy: proxyURL,
		})
		rep.Probes.TCP = append(rep.Probes.TCP, viaProxy)
		proxyTCPOK = viaProxy.OK
		_ = proxyKey
	}

	// Prove the proxy ports are alive: lsof run as a normal user cannot see a
	// root-owned listener, so reachability must come from a real TCP connect.
	proxyReachable := probeProxyReachability(ctx, rep.Env, proxyReachTimeout)
	if proxyTCPOK {
		if host, port := netparse.ProxyHostPort(proxyURL); host != "" && port != 0 {
			proxyReachable[port] = true
		}
	}

	// Once the direct TCP handshake has failed, every later direct probe would
	// burn a full `--timeout` on a path we already know is dead (3 x 8s = 24s
	// of waiting in a proxy-only environment). Short-circuit them instead.
	directBlocked := !directTCP.OK
	directSkipReason := fmt.Sprintf("直连 TCP 已失败（%s），跳过同样走直连的探测", directTCP.Err)

	tlsWanted := wantTLS(t, opts)
	if _, ok := probe.IsBannerPort(t.Port); ok && !tlsWanted {
		if directBlocked {
			rep.Probes.Banner = model.BannerResult{Attempted: false, SkippedReason: directSkipReason}
		} else {
			rep.Probes.Banner = probe.ReadBanner(ctx, probe.TCPOptions{
				Host: t.Host, Port: t.Port, IP: primaryIP, Timeout: opts.Timeout,
			})
		}
	}

	if tlsWanted {
		if directBlocked {
			rep.Probes.TLS = model.TLSResult{Attempted: false, SkippedReason: directSkipReason}
		} else {
			rep.Probes.TLS = probe.ProbeTLS(ctx, probe.TLSOptions{
				Host: t.Host, Port: t.Port, IP: primaryIP, Timeout: opts.Timeout, Insecure: opts.Insecure,
			})
		}
		// In a proxy-only environment the direct handshake can never work, so
		// take the certificate / MITM picture through the proxy instead.
		if proxyURL != "" && proxyTCPOK && !rep.Probes.TLS.OK {
			viaProxyTLS := probe.ProbeTLS(ctx, probe.TLSOptions{
				Host: t.Host, Port: t.Port, Timeout: opts.Timeout,
				Proxy: proxyURL, Insecure: opts.Insecure,
			})
			viaProxyTLS.ViaProxy = proxyURL
			rep.Probes.TLSViaProxy = &viaProxyTLS
		}
	} else {
		rep.Probes.TLS = model.TLSResult{Attempted: false, SkippedReason: fmt.Sprintf("端口 %d 按明文处理（--tls 可强制）", t.Port)}
	}

	if wantHTTP(t, tlsWanted, opts) {
		base := probeBaseURL(t, tlsWanted)
		if directBlocked {
			rep.Probes.HTTP = append(rep.Probes.HTTP, model.HTTPResult{
				Label: "h1-direct", Mode: "direct", SkippedReason: directSkipReason,
			})
			if tlsWanted {
				rep.Probes.HTTP = append(rep.Probes.HTTP, model.HTTPResult{
					Label: "h2-direct", Mode: "direct", SkippedReason: directSkipReason,
				})
			}
		} else {
			rep.Probes.HTTP = append(rep.Probes.HTTP, probe.ProbeHTTP(ctx, probe.HTTPOptions{
				URL: base, Label: "h1-direct", Mode: "direct", NoHTTP2: true,
				IP: primaryIP, Timeout: opts.Timeout, Insecure: opts.Insecure,
			}))
			if tlsWanted {
				rep.Probes.HTTP = append(rep.Probes.HTTP, probe.ProbeHTTP(ctx, probe.HTTPOptions{
					URL: base, Label: "h2-direct", Mode: "direct", ForceH2: true,
					IP: primaryIP, Timeout: opts.Timeout, Insecure: opts.Insecure,
				}))
			}
		}
		if proxyURL != "" {
			rep.Probes.HTTP = append(rep.Probes.HTTP, probe.ProbeHTTP(ctx, probe.HTTPOptions{
				URL: base, Label: "h1-envproxy", Mode: "proxy", Proxy: proxyURL,
				Timeout: opts.Timeout, Insecure: opts.Insecure,
			}))
		}
	}

	if opts.WS {
		rep.Probes.WS = probe.ProbeWS(ctx, probe.WSOptions{
			Host: t.Host, Port: t.Port, Path: opts.WSPath, TLS: tlsWanted,
			IP: primaryIP, Timeout: opts.Timeout, Proxy: proxyURL, Insecure: opts.Insecure,
		})
	}
	if opts.SSE {
		u, err := url.Parse(probeBaseURL(t, tlsWanted))
		if err != nil {
			return diagnose.Attribution{}, err
		}
		u.Path = opts.SSEPath
		rep.Probes.SSE = probe.ProbeSSE(ctx, probe.SSEOptions{
			URL: u, Timeout: opts.Timeout, HoldFor: opts.Hold, Proxy: proxyURL,
			IP: primaryIP, Insecure: opts.Insecure,
		})
	}

	// --- rules -----------------------------------------------------------
	var rows []diagnose.RouteTableRow
	for _, r := range routeTable {
		rows = append(rows, diagnose.RouteTableRow{
			Destination: r.Destination,
			Gateway:     r.Gateway,
			Interface:   r.Interface,
			PrefixLen:   r.PrefixLen,
			CatchAll:    r.CatchAll,
		})
	}
	rep.Findings, rep.Verdict = diagnose.Analyze(diagnose.Input{
		Report:         rep,
		Attribution:    attr,
		RouteTable:     rows,
		ProxyReachable: proxyReachable,
		Services:       services,
		EnableWS:       opts.WS,
		EnableSSE:      opts.SSE,
		TLSExpected:    tlsWanted,
	})
	return attr, nil
}

func runProcessMode(ctx context.Context, col platform.Collector, rep *model.Report, opts *Options) error {
	collectEnvironment(ctx, col, rep)
	// The env rules run in this mode too, so the proxy ports must be proven
	// alive here as well — otherwise a root-owned listener would still be
	// reported as a dead proxy.
	proxyReachable := probeProxyReachability(ctx, rep.Env, proxyReachTimeout)
	p := &model.ProcessInfo{Requested: opts.Proc}
	if opts.PID != 0 {
		p.Requested = strconv.Itoa(opts.PID)
		p.PIDs = []int{opts.PID}
	} else {
		pids, err := col.PIDsByName(ctx, opts.Proc)
		if err != nil {
			p.Err = err.Error()
			rep.Process = p
			rep.Findings, rep.Verdict = diagnose.Analyze(diagnose.Input{Report: rep, ProxyReachable: proxyReachable})
			return nil
		}
		if len(pids) == 0 {
			p.Err = fmt.Sprintf("没有找到命令行包含 %q 的进程", opts.Proc)
			rep.Process = p
			rep.Findings, rep.Verdict = diagnose.Analyze(diagnose.Input{Report: rep, ProxyReachable: proxyReachable})
			return nil
		}
		sort.Ints(pids)
		p.PIDs = pids
	}

	for _, pid := range p.PIDs {
		socks, err := col.ProcessSockets(ctx, pid)
		if err != nil {
			p.Err = err.Error()
			continue
		}
		if len(socks) > 0 && p.Command == "" {
			p.Command = socks[0].Command
		}
		p.Sockets = append(p.Sockets, socks...)
	}
	if p.Command == "" {
		p.Command = "pid " + strings.Join(mapInts(p.PIDs), ",")
	}
	rep.Process = p

	// Give the process mode the same environment findings so the output is
	// useful on its own.
	rep.DNS = model.DNSResult{Skipped: true, SkippedReason: "进程模式不做解析"}
	rep.Findings, rep.Verdict = diagnose.Analyze(diagnose.Input{Report: rep, ProxyReachable: proxyReachable})
	return nil
}

func mapInts(in []int) []string {
	out := make([]string, 0, len(in))
	for _, n := range in {
		out = append(out, strconv.Itoa(n))
	}
	return out
}

func hasInterface(list []model.Interface, name string) bool {
	for _, i := range list {
		if i.Name == name {
			return true
		}
	}
	return false
}

func wantTLS(t model.Target, opts *Options) bool {
	if opts.ForceTLS {
		return true
	}
	if opts.NoTLS {
		return false
	}
	switch strings.ToLower(t.Scheme) {
	case "http", "ws":
		return false
	case "https", "wss":
		return true
	}
	return tlsPorts[t.Port]
}

func wantHTTP(t model.Target, tlsWanted bool, opts *Options) bool {
	if opts.NoHTTP {
		return false
	}
	explicitScheme := strings.Contains(t.Raw, "://")
	if explicitScheme {
		switch strings.ToLower(t.Scheme) {
		case "http", "https", "ws", "wss":
			return true
		}
	}
	if tlsWanted {
		return !nonHTTPTLSPorts[t.Port]
	}
	return plainHTTPPorts[t.Port]
}

func schemeForProbe(t model.Target) string {
	switch t.Scheme {
	case "https", "wss":
		return "https"
	case "http", "ws":
		return "http"
	default:
		if tlsPorts[t.Port] {
			return "https"
		}
		if plainHTTPPorts[t.Port] {
			return "http"
		}
		return "tcp"
	}
}

func baseURL(t model.Target) string {
	scheme := t.Scheme
	if scheme == "" || scheme == "tcp" {
		if tlsPorts[t.Port] {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	path := t.Path
	if path == "" {
		path = "/"
	}
	return scheme + "://" + netparse.JoinHostPort(t.Host, t.Port) + path
}

func probeBaseURL(t model.Target, tlsWanted bool) string {
	scheme := "http"
	defaultP := 80
	if tlsWanted {
		scheme = "https"
		defaultP = 443
	}
	host := t.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if t.Port != 0 && t.Port != defaultP {
		host = netparse.JoinHostPort(t.Host, t.Port)
	}
	path := t.Path
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}

func dohEndpointFromURL(raw string) (probe.DoHEndpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return probe.DoHEndpoint{}, fmt.Errorf("无法解析 DoH 端点 %q: %w", raw, err)
	}
	if u.Scheme != "https" {
		return probe.DoHEndpoint{}, fmt.Errorf("DoH 端点必须是 https://，得到 %q", raw)
	}
	host := u.Hostname()
	ep := probe.DoHEndpoint{Name: host, URL: raw, SNI: host}
	if ip := net.ParseIP(host); ip != nil {
		ep.DialIP = ip.String()
		// An IP-literal DoH endpoint still needs a name to validate the
		// certificate against; fall back to the URL host.
		ep.SNI = host
	} else {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return probe.DoHEndpoint{}, fmt.Errorf("无法解析 DoH 端点主机 %q: %v", host, err)
		}
		ep.DialIP = ips[0].String()
	}
	return ep, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
