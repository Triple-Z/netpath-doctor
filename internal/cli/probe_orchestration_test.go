package cli

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/linuxparse"
	"github.com/Triple-Z/netpath-doctor/internal/platform"
)

// baseCollector is a platform.Collector that never touches the host, so the
// probe orchestration can be exercised deterministically.
type baseCollector struct{}

func (b *baseCollector) Name() string { return "fake" }

func (b *baseCollector) DNSConfig(context.Context) (*model.DNSConfig, error) { return nil, nil }
func (b *baseCollector) SystemProxy(context.Context) (*model.SystemProxy, error) {
	return nil, nil
}

func (b *baseCollector) RouteTo(_ context.Context, ip net.IP) (*model.Route, error) {
	return &model.Route{Queried: ip.String(), Destination: "127.0.0.1", Interface: "lo0"}, nil
}
func (b *baseCollector) Interfaces(context.Context) ([]model.Interface, error) { return nil, nil }
func (b *baseCollector) Interface(_ context.Context, name string) (*model.Interface, error) {
	return &model.Interface{Name: name, Kind: "loopback"}, nil
}
func (b *baseCollector) RouteTable(context.Context) ([]platform.RouteTableEntry, error) {
	return nil, nil
}
func (b *baseCollector) Agents(context.Context) ([]model.Agent, error)       { return nil, nil }
func (b *baseCollector) Listeners(context.Context) ([]model.Listener, error) { return nil, nil }
func (b *baseCollector) ProcessSockets(context.Context, int) ([]model.Socket, error) {
	return nil, nil
}
func (b *baseCollector) PIDsByName(context.Context, string) ([]int, error) { return nil, nil }
func (b *baseCollector) SystemResolve(_ context.Context, host string) ([]string, error) {
	return []string{"127.0.0.1"}, nil
}
func (b *baseCollector) NetworkServices(context.Context) []string { return nil }

// linuxLikeCollector adds the IPRules method the Linux collector exposes.
type linuxLikeCollector struct {
	baseCollector
	ipRules []linuxparse.IPRule
}

func (l *linuxLikeCollector) IPRules(context.Context) []linuxparse.IPRule { return l.ipRules }

func TestCollectIPRulesFromLinuxCollector(t *testing.T) {
	col := &linuxLikeCollector{ipRules: []linuxparse.IPRule{
		{Priority: 0, From: "all", Table: "local"},
		{Priority: 5270, From: "all", Table: "52", Raw: "5270: from all lookup 52"},
	}}
	rep := &model.Report{}
	collectIPRules(context.Background(), col, rep)
	if len(rep.IPRules) != 2 {
		t.Fatalf("IPRules = %+v", rep.IPRules)
	}
	if rep.IPRules[1].Priority != 5270 || rep.IPRules[1].Table != "52" {
		t.Fatalf("converted rule = %+v", rep.IPRules[1])
	}
	if rep.IPRules[1].Raw == "" {
		t.Fatal("the raw rule line must be preserved")
	}
}

func TestCollectIPRulesSkippedWithoutPolicyRouting(t *testing.T) {
	rep := &model.Report{}
	collectIPRules(context.Background(), &baseCollector{}, rep)
	if rep.IPRules != nil {
		t.Fatalf("IPRules must stay empty, got %+v", rep.IPRules)
	}
}

func TestProbeProxyReachability(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	livePort := l.Addr().(*net.TCPAddr).Port
	dead := freeClosedPort(t)

	env := model.EnvProxy{
		HTTPProxy:  "http://127.0.0.1:" + strconv.Itoa(livePort),
		HTTPSProxy: "http://127.0.0.1:" + strconv.Itoa(livePort), // duplicate endpoint
		AllProxy:   "socks5://127.0.0.1:" + strconv.Itoa(dead),
	}
	got := probeProxyReachability(context.Background(), env, 500*time.Millisecond)
	if !got[livePort] {
		t.Fatalf("a listening port must be reported reachable: %v", got)
	}
	if got[dead] {
		t.Fatalf("a closed port must not be reported reachable: %v", got)
	}
	if len(got) != 2 {
		t.Fatalf("duplicate endpoints must be probed once: %v", got)
	}
}

func TestProbeProxyReachabilityEmptyEnv(t *testing.T) {
	if got := probeProxyReachability(context.Background(), model.EnvProxy{}, time.Second); len(got) != 0 {
		t.Fatalf("no proxy configured must yield no probes, got %v", got)
	}
}

func freeClosedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func TestRunTargetModeShortCircuitsDirectProbes(t *testing.T) {
	dead := freeClosedPort(t)
	opts := &Options{
		Target: "https://127.0.0.1:" + strconv.Itoa(dead) + "/", Path: "/",
		Timeout: 500 * time.Millisecond, NoDoH: true, NoUDP: true, MaxIPs: 2,
	}
	rep := &model.Report{Mode: "target", Target: mustTarget(t, opts.Target)}

	start := time.Now()
	if _, err := runTargetMode(context.Background(), &baseCollector{}, rep, opts); err != nil {
		t.Fatalf("runTargetMode: %v", err)
	}
	elapsed := time.Since(start)

	if len(rep.Probes.TCP) == 0 || rep.Probes.TCP[0].OK {
		t.Fatalf("the direct TCP probe must have failed: %+v", rep.Probes.TCP)
	}
	if rep.Probes.TLS.Attempted {
		t.Fatalf("TLS must be skipped once the direct TCP handshake failed: %+v", rep.Probes.TLS)
	}
	if rep.Probes.TLS.SkippedReason == "" {
		t.Fatal("a skipped TLS probe must explain itself")
	}
	if len(rep.Probes.HTTP) != 2 {
		t.Fatalf("h1-direct and h2-direct must both be recorded as skipped: %+v", rep.Probes.HTTP)
	}
	for _, h := range rep.Probes.HTTP {
		if h.Mode != "direct" {
			continue
		}
		if h.OK || h.Err != "" {
			t.Fatalf("a skipped direct HTTP probe must not have run: %+v", h)
		}
		if h.SkippedReason == "" {
			t.Fatalf("a skipped direct HTTP probe must explain itself: %+v", h)
		}
	}
	if elapsed > 5*time.Second {
		t.Fatalf("the pipeline took %s; the direct probes were not short-circuited", elapsed)
	}
	for _, f := range rep.Findings {
		if f.Code == "TLS_FAIL" || f.Code == "HTTP_FAIL" {
			t.Fatalf("skipped probes must not raise %s: %+v", f.Code, rep.Findings)
		}
	}
}

func TestRunTargetModeProbesWhenDirectTCPOk(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			// Answer nothing: TCP is up, the application layer is not.
			go func() {
				defer c.Close()
				time.Sleep(200 * time.Millisecond)
			}()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port

	opts := &Options{
		Target: "http://127.0.0.1:" + strconv.Itoa(port) + "/", Path: "/",
		Timeout: 500 * time.Millisecond, NoDoH: true, NoUDP: true, MaxIPs: 2,
	}
	rep := &model.Report{Mode: "target", Target: mustTarget(t, opts.Target)}
	if _, err := runTargetMode(context.Background(), &baseCollector{}, rep, opts); err != nil {
		t.Fatalf("runTargetMode: %v", err)
	}
	if len(rep.Probes.TCP) == 0 || !rep.Probes.TCP[0].OK {
		t.Fatalf("the direct TCP probe must have succeeded: %+v", rep.Probes.TCP)
	}
	if len(rep.Probes.HTTP) == 0 {
		t.Fatal("the direct HTTP probe must have run")
	}
	for _, h := range rep.Probes.HTTP {
		if h.Mode == "direct" && h.SkippedReason != "" {
			t.Fatalf("a reachable direct path must not be skipped: %+v", h)
		}
	}
}
