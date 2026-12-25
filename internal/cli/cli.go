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
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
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
	EBPF        bool          // --ebpf: use the optional kernel observer
	EBPFHelper  string        // --ebpf-helper: explicit path to it
	Watch       time.Duration // --watch: observation window of the process mode
	// Lang is the resolved output language. It is decided before the flag set
	// is built so that --help and flag parse errors speak it too.
	Lang i18n.Lang
	// LangRaw is the raw --lang value, kept so the flag package can consume it.
	LangRaw string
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
	// The language has to be known before the flag set exists: `--help` and
	// flag parse errors are rendered through fs.Usage / fs.PrintDefaults.
	lang, err := i18n.Detect(args, os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, "netpath-doctor:", err)
		return 2
	}
	opts, err := parseFlags(args, stderr, lang)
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
	fmt.Fprint(stdout, render.Render(report, attr, render.Options{
		Color: !opts.NoColor && isTTY(stdout),
		Lang:  opts.Lang,
	}))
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

func parseFlags(args []string, stderr io.Writer, lang i18n.Lang) (*Options, error) {
	lang = i18n.OrDefault(lang)
	fs := flag.NewFlagSet("netpath-doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := &Options{Lang: lang}

	fs.IntVar(&o.PID, "pid", 0, i18n.T(lang, i18n.MsgFlagPID))
	fs.StringVar(&o.Proc, "proc", "", i18n.T(lang, i18n.MsgFlagProc))
	fs.IntVar(&o.Port, "port", 0, i18n.T(lang, i18n.MsgFlagPort))
	fs.StringVar(&o.Path, "path", "/", i18n.T(lang, i18n.MsgFlagPath))
	fs.BoolVar(&o.JSON, "json", false, i18n.T(lang, i18n.MsgFlagJSON))
	fs.BoolVar(&o.NoColor, "no-color", false, i18n.T(lang, i18n.MsgFlagNoColor))
	fs.DurationVar(&o.Timeout, "timeout", 8*time.Second, i18n.T(lang, i18n.MsgFlagTimeout))
	fs.BoolVar(&o.WS, "ws", false, i18n.T(lang, i18n.MsgFlagWS))
	fs.StringVar(&o.WSPath, "ws-path", "/", i18n.T(lang, i18n.MsgFlagWSPath))
	fs.BoolVar(&o.SSE, "sse", false, i18n.T(lang, i18n.MsgFlagSSE))
	fs.StringVar(&o.SSEPath, "sse-path", "/", i18n.T(lang, i18n.MsgFlagSSEPath))
	fs.DurationVar(&o.Hold, "sse-hold", 2*time.Second, i18n.T(lang, i18n.MsgFlagSSEHold))
	fs.BoolVar(&o.NoDoH, "no-doh", false, i18n.T(lang, i18n.MsgFlagNoDoH))
	fs.StringVar(&o.DoH, "doh", "", i18n.T(lang, i18n.MsgFlagDoH))
	fs.BoolVar(&o.NoUDP, "no-udp", false, i18n.T(lang, i18n.MsgFlagNoUDP))
	fs.BoolVar(&o.NoHTTP, "no-http", false, i18n.T(lang, i18n.MsgFlagNoHTTP))
	fs.BoolVar(&o.NoTLS, "no-tls", false, i18n.T(lang, i18n.MsgFlagNoTLS))
	fs.BoolVar(&o.ForceTLS, "tls", false, i18n.T(lang, i18n.MsgFlagTLS))
	fs.BoolVar(&o.Insecure, "insecure", false, i18n.T(lang, i18n.MsgFlagInsecure))
	fs.BoolVar(&o.Verbose, "v", false, i18n.T(lang, i18n.MsgFlagVerbose))
	fs.BoolVar(&o.ShowVersion, "version", false, i18n.T(lang, i18n.MsgFlagVersion))
	fs.StringVar(&o.FakeIPRange, "fakeip-range", "", i18n.T(lang, i18n.MsgFlagFakeIPRange))
	fs.IntVar(&o.MaxIPs, "max-ips", 2, i18n.T(lang, i18n.MsgFlagMaxIPs))
	// The language itself is already resolved by the pre-scan, but the flag is
	// still registered so it shows up in --help and is consumed by the parser.
	fs.StringVar(&o.LangRaw, "lang", "", i18n.T(lang, i18n.MsgFlagLang))
	registerRedactFlags(fs, o, lang)
	registerTraceFlags(fs, o, lang)

	fs.Usage = func() {
		fmt.Fprintf(stderr, "%s\n\n%s\n%s\n%s\n%s\n\n%s\n%s\n%s\n%s\n%s\n%s\n\n%s\n",
			i18n.T(lang, i18n.MsgUsageTitle),
			i18n.T(lang, i18n.MsgUsageUsage),
			i18n.T(lang, i18n.MsgUsageLineTarget),
			i18n.T(lang, i18n.MsgUsageLinePID),
			i18n.T(lang, i18n.MsgUsageLineProc),
			i18n.T(lang, i18n.MsgUsageExamples),
			i18n.T(lang, i18n.MsgUsageExample1),
			i18n.T(lang, i18n.MsgUsageExample2),
			i18n.T(lang, i18n.MsgUsageExample3),
			i18n.T(lang, i18n.MsgUsageExample4),
			i18n.T(lang, i18n.MsgUsageExample5),
			i18n.T(lang, i18n.MsgUsageFlags),
		)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if o.LangRaw != "" {
		// The pre-scan already validated this, but `--lang` may also arrive
		// after "--" or in a form the pre-scan deliberately skipped.
		parsed, ok := i18n.Parse(o.LangRaw)
		if !ok {
			return nil, fmt.Errorf("%s", i18n.T(lang, i18n.MsgErrLangUnknown, i18n.Vars{
				"source": "--lang", "value": o.LangRaw,
			}))
		}
		o.Lang = parsed
	}
	rest := fs.Args()
	if !o.ShowVersion && o.PID == 0 && o.Proc == "" && len(rest) == 0 {
		fs.Usage()
		return nil, errors.New(i18n.T(o.Lang, i18n.MsgErrNeedTarget))
	}
	if len(rest) > 0 {
		o.Target = rest[0]
	}
	if !o.ShowVersion {
		if err := checkTraceFlags(fs, o); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// ParseTarget normalises the CLI argument into a Target.
func ParseTarget(lang i18n.Lang, raw string, portFlag int, pathFlag string) (model.Target, error) {
	lang = i18n.OrDefault(lang)
	t := model.Target{Raw: raw, Path: pathFlag}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return t, errors.New(i18n.T(lang, i18n.MsgErrEmptyTarget))
	}

	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return t, fmt.Errorf("%s", i18n.T(lang, i18n.MsgErrParseURL, i18n.Vars{
				"url": raw, "err": err.Error(),
			}))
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
	lang := i18n.OrDefault(opts.Lang)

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
		Lang:        lang.String(),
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
		t, err := ParseTarget(lang, opts.Target, opts.Port, opts.Path)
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

// tunHolderCollector is implemented by the Linux collector only. It answers
// "which process really holds this interface" from /proc/<pid>/fdinfo; every
// other platform has no such view, so the assertion yields nothing and the
// ownership stays a heuristic.
type tunHolderCollector interface {
	TUNHolders(ctx context.Context, iface string) []platform.TUNHolder
}

// tunScanTimeout bounds the /proc scan. It is an evidence upgrade, never a
// reason to stall the report.
const tunScanTimeout = 3 * time.Second

// pickTUNHolder asks the collector for kernel evidence about the egress
// interface and returns nil when there is none — a nil result is not an error,
// it just means the heuristic stays in charge.
func pickTUNHolder(ctx context.Context, col platform.Collector, agents []model.Agent, iface *model.Interface) *diagnose.TUNHolder {
	if iface == nil || iface.Name == "" {
		return nil
	}
	tc, ok := col.(tunHolderCollector)
	if !ok {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, tunScanTimeout)
	defer cancel()
	holders := tc.TUNHolders(cctx, iface.Name)
	if len(holders) == 0 {
		return nil
	}
	// Several processes can share one TUN (a daemon and its helper). The
	// collector returns them sorted by PID; prefer one we already recognise as
	// a network agent so the report names the daemon.
	for _, h := range holders {
		for _, a := range agents {
			if a.PID == h.PID {
				return toDiagnoseHolder(h)
			}
		}
	}
	return toDiagnoseHolder(holders[0])
}

func toDiagnoseHolder(h platform.TUNHolder) *diagnose.TUNHolder {
	return &diagnose.TUNHolder{PID: h.PID, Comm: h.Comm, Source: h.Source}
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
	lang := repLang(rep, opts)

	// --- DNS -------------------------------------------------------------
	dohEps := probe.DefaultDoHEndpoints
	if opts.DoH != "" {
		dohEps = nil
		for _, raw := range strings.Split(opts.DoH, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			ep, err := dohEndpointFromURL(lang, raw)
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
		Lang:        lang,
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
	attr := diagnose.AttributeInterfaceWithHolder(lang, egressIface, egressRoute, rep.Agents, services,
		pickTUNHolder(ctx, col, rep.Agents, egressIface))

	// --- probes ----------------------------------------------------------
	primaryIP := ""
	if len(traceIPs) > 0 {
		primaryIP = traceIPs[0]
	}

	trace := startProbeTrace(ctx, opts)
	directTCP := probe.DialTCP(ctx, probe.TCPOptions{
		Host: t.Host, Port: t.Port, IP: primaryIP, Timeout: opts.Timeout, Lang: lang,
		Control: trace.control("direct"),
	})
	rep.Probes.TCP = append(rep.Probes.TCP, directTCP)

	proxyURL, proxyKey := rep.Env.Effective(schemeForProbe(t))
	proxyTCPOK := false
	if proxyURL != "" {
		viaProxy := probe.DialTCP(ctx, probe.TCPOptions{
			Host: t.Host, Port: t.Port, Timeout: opts.Timeout, Proxy: proxyURL, Lang: lang,
			Control: trace.control("proxy"),
		})
		rep.Probes.TCP = append(rep.Probes.TCP, viaProxy)
		proxyTCPOK = viaProxy.OK
		_ = proxyKey
	}
	trace.finish(ctx, col, rep)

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
	directSkipReason := i18n.T(lang, i18n.MsgSkipDirectTCPFailed, i18n.Vars{"err": directTCP.Err})

	tlsWanted := wantTLS(t, opts)
	if _, ok := probe.IsBannerPort(t.Port); ok && !tlsWanted {
		if directBlocked {
			rep.Probes.Banner = model.BannerResult{Attempted: false, SkippedReason: directSkipReason}
		} else {
			rep.Probes.Banner = probe.ReadBanner(ctx, probe.TCPOptions{
				Host: t.Host, Port: t.Port, IP: primaryIP, Timeout: opts.Timeout, Lang: lang,
			})
		}
	}

	if tlsWanted {
		if directBlocked {
			rep.Probes.TLS = model.TLSResult{Attempted: false, SkippedReason: directSkipReason}
		} else {
			rep.Probes.TLS = probe.ProbeTLS(ctx, probe.TLSOptions{
				Host: t.Host, Port: t.Port, IP: primaryIP, Timeout: opts.Timeout,
				Insecure: opts.Insecure, Lang: lang,
			})
		}
		// In a proxy-only environment the direct handshake can never work, so
		// take the certificate / MITM picture through the proxy instead.
		if proxyURL != "" && proxyTCPOK && !rep.Probes.TLS.OK {
			viaProxyTLS := probe.ProbeTLS(ctx, probe.TLSOptions{
				Host: t.Host, Port: t.Port, Timeout: opts.Timeout,
				Proxy: proxyURL, Insecure: opts.Insecure, Lang: lang,
			})
			viaProxyTLS.ViaProxy = proxyURL
			rep.Probes.TLSViaProxy = &viaProxyTLS
		}
	} else {
		rep.Probes.TLS = model.TLSResult{Attempted: false, SkippedReason: i18n.T(lang, i18n.MsgSkipPlaintextPort, i18n.Vars{"port": t.Port})}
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
			Lang: lang,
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
			IP: primaryIP, Insecure: opts.Insecure, Lang: lang,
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
		Lang:           lang,
	})
	return attr, nil
}

func runProcessMode(ctx context.Context, col platform.Collector, rep *model.Report, opts *Options) error {
	collectEnvironment(ctx, col, rep)
	lang := repLang(rep, opts)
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
			noProcessToWatch(rep, opts)
			rep.Findings, rep.Verdict = diagnose.Analyze(diagnose.Input{Report: rep, ProxyReachable: proxyReachable, Lang: lang})
			return nil
		}
		if len(pids) == 0 {
			p.Err = i18n.T(lang, i18n.MsgErrProcNotFound, i18n.Vars{"name": opts.Proc})
			rep.Process = p
			noProcessToWatch(rep, opts)
			rep.Findings, rep.Verdict = diagnose.Analyze(diagnose.Input{Report: rep, ProxyReachable: proxyReachable, Lang: lang})
			return nil
		}
		sort.Ints(pids)
		p.PIDs = pids
	}

	watch := startWatch(ctx, opts, p.PIDs)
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
	finishWatch(ctx, watch, opts.Watch, rep)

	// Give the process mode the same environment findings so the output is
	// useful on its own.
	rep.DNS = model.DNSResult{Skipped: true, SkippedReason: i18n.T(lang, i18n.MsgSkipProcModeNoDNS)}
	rep.Findings, rep.Verdict = diagnose.Analyze(diagnose.Input{Report: rep, ProxyReachable: proxyReachable, Lang: lang})
	return nil
}

// repLang resolves the language of a report under construction: the report's
// own Lang wins (Diagnose stamps it), then the options, then the default.
func repLang(rep *model.Report, opts *Options) i18n.Lang {
	if rep != nil && rep.Lang != "" {
		return i18n.OrDefault(i18n.Lang(rep.Lang))
	}
	if opts != nil && opts.Lang != "" {
		return i18n.OrDefault(opts.Lang)
	}
	return i18n.Default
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

func dohEndpointFromURL(lang i18n.Lang, raw string) (probe.DoHEndpoint, error) {
	lang = i18n.OrDefault(lang)
	u, err := url.Parse(raw)
	if err != nil {
		return probe.DoHEndpoint{}, fmt.Errorf("%s", i18n.T(lang, i18n.MsgErrDoHParse, i18n.Vars{
			"url": raw, "err": err.Error(),
		}))
	}
	if u.Scheme != "https" {
		return probe.DoHEndpoint{}, fmt.Errorf("%s", i18n.T(lang, i18n.MsgErrDoHScheme, i18n.Vars{"url": raw}))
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
			return probe.DoHEndpoint{}, fmt.Errorf("%s", i18n.T(lang, i18n.MsgErrDoHResolve, i18n.Vars{
				"host": host, "err": errString(err),
			}))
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
