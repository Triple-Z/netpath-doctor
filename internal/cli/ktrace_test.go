package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/platform"
)

type fakeTracer struct {
	opts    platform.TraceOptions
	done    chan struct{}
	stopped bool
	stop    func() ktrace.Capture
	off     bool
}

func (f *fakeTracer) Running() bool         { return !f.off }
func (f *fakeTracer) Done() <-chan struct{} { return f.done }
func (f *fakeTracer) Stop() ktrace.Capture  { f.stopped = true; return f.stop() }

func useFake(t *testing.T, f *fakeTracer) {
	t.Helper()
	oldStart, oldCookie := startTrace, socketCookie
	t.Cleanup(func() { startTrace, socketCookie = oldStart, oldCookie })
	startTrace = func(_ context.Context, o platform.TraceOptions) kernelTracer { f.opts = o; return f }
	socketCookie = func(uintptr) uint64 { return 7 }
}

func TestTraceFlagCombinations(t *testing.T) {
	for args, ok := range map[string]bool{
		"--ebpf example.com":                    true,
		"--ebpf --ebpf-helper /x/h example.com": true,
		"--ebpf --pid 1 --watch 10s":            true,
		"--ebpf --proc a --watch 60s":           true,
		"--ebpf --watch 10s example.com":        false,
		"--watch 10s --pid 1":                   false,
		"--ebpf --pid 1":                        false,
		"--ebpf --pid 1 --watch 61s":            false,
		"--ebpf --pid 1 --watch 0s":             false,
		"--ebpf --pid 1 --watch -1s":            false,
		"--ebpf-helper /x/h example.com":        false,
		"--version --watch 10s":                 true,
	} {
		_, err := parseFlags(strings.Fields(args), &bytes.Buffer{}, i18n.LangEN)
		if (err == nil) != ok {
			t.Errorf("%q: err = %v", args, err)
		}
	}
	// Usage errors exit with 2, like every other bad flag.
	if code := Run([]string{"--watch", "10s", "example.com"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
		t.Errorf("exit code %d", code)
	}
}

func listen(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l.Addr().String()
}

func runJSON(t *testing.T, args ...string) model.Report {
	t.Helper()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, "")
	}
	var out, errb bytes.Buffer
	if code := Run(append([]string{"--json", "--lang", "en", "--no-http", "--timeout", "2s"}, args...), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var r model.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// Without --ebpf no helper is started and the report has no trace of it.
func TestDefaultNeverStartsTheHelper(t *testing.T) {
	startOld := startTrace
	defer func() { startTrace = startOld }()
	startTrace = func(context.Context, platform.TraceOptions) kernelTracer {
		t.Error("the helper was started without --ebpf")
		return &fakeTracer{off: true, stop: func() ktrace.Capture { return ktrace.Capture{} }}
	}
	if r := runJSON(t, listen(t)); r.KernelTrace != nil {
		t.Errorf("%+v", r.KernelTrace)
	}
	if r := runJSON(t, "--pid", strconv.Itoa(os.Getpid())); r.KernelTrace != nil {
		t.Errorf("%+v", r.KernelTrace)
	}
}

func TestProbeTraceEndToEnd(t *testing.T) {
	addr := listen(t)
	f := &fakeTracer{stop: func() ktrace.Capture {
		return ktrace.Capture{Features: ktrace.Features, End: 5e6, WindowMs: 4, Events: []ktrace.Event{
			{Kind: ktrace.KindState, TS: 1e6, Conn: 1, Cookie: 7, PID: 1, Old: 7, New: 2, Src: "127.0.0.1:0", Dst: addr, SameNetNS: true},
			{Kind: ktrace.KindState, TS: 1e6, Conn: 2, Cookie: 8, PID: 1, Old: 7, New: 2, Src: "127.0.0.1:0", Dst: addr},
			{Kind: ktrace.KindState, TS: 2e6, Conn: 1, Old: 2, New: 1, Src: "127.0.0.1:5000", Dst: addr},
		}}
	}}
	useFake(t, f)
	r := runJSON(t, "--ebpf", "--ebpf-helper", "/x/h", addr)
	if f.opts.Mode != ktrace.ModeProbe || f.opts.Helper != "/x/h" || len(f.opts.PIDs) != 0 || !f.stopped {
		t.Errorf("options %+v stopped=%v", f.opts, f.stopped)
	}
	kt := r.KernelTrace
	if kt == nil || kt.Status != ktrace.StatusOK || len(kt.Flows) != 1 {
		t.Fatalf("%+v", kt)
	}
	if fl := kt.Flows[0]; fl.RequestedAddr != addr || fl.Mode != "direct" || fl.Outcome != ktrace.OutcomeEstablished {
		t.Errorf("%+v", fl)
	}
}

// Every reason leaves the normal diagnosis and the exit code alone.
func TestTraceDegrades(t *testing.T) {
	addr := listen(t)
	for _, reason := range ktrace.Reasons {
		useFake(t, &fakeTracer{off: true, stop: func() ktrace.Capture { return ktrace.Capture{ReasonCode: reason, Err: "why"} }})
		r := runJSON(t, "--ebpf", addr)
		if r.KernelTrace == nil || r.KernelTrace.Status != ktrace.StatusUnavailable || r.KernelTrace.ReasonCode != reason {
			t.Errorf("%s: %+v", reason, r.KernelTrace)
		}
		if len(r.Probes.TCP) != 1 || !r.Probes.TCP[0].OK {
			t.Errorf("%s: the probe did not run: %+v", reason, r.Probes.TCP)
		}
		found := false
		for _, x := range r.Findings {
			found = found || x.Code == "KTRACE_UNAVAILABLE" && x.Severity == model.SevInfo && strings.Contains(x.Detail, "why")
		}
		if !found {
			t.Errorf("%s: no finding explains it", reason)
		}
	}
}

func TestWatch(t *testing.T) {
	f := &fakeTracer{stop: func() ktrace.Capture {
		return ktrace.Capture{Features: ktrace.WantedFeatures(ktrace.ModeWatch), Events: []ktrace.Event{
			{Kind: ktrace.KindState, TS: 1e6, Conn: 1, PID: 42, Comm: "app", Old: 7, New: 2, Dst: "203.0.113.9:443"},
			{Kind: ktrace.KindState, TS: 2e6, Conn: 1, Old: 2, New: 7, Errno: 111, Dst: "203.0.113.9:443"},
		}}
	}}
	useFake(t, f)
	begin := time.Now()
	r := runJSON(t, "--ebpf", "--watch", "300ms", "--pid", strconv.Itoa(os.Getpid()))
	if time.Since(begin) < 300*time.Millisecond {
		t.Error("the window was cut short")
	}
	if f.opts.Mode != ktrace.ModeWatch || len(f.opts.PIDs) != 1 || f.opts.PIDs[0] != os.Getpid() {
		t.Errorf("options %+v", f.opts)
	}
	if r.KernelTrace == nil || len(r.KernelTrace.Flows) != 1 || r.KernelTrace.Flows[0].Outcome != ktrace.OutcomeRefused {
		t.Fatalf("%+v", r.KernelTrace)
	}

	// A helper that dies does not leave the user waiting.
	f.done = make(chan struct{})
	close(f.done)
	begin = time.Now()
	runJSON(t, "--ebpf", "--watch", "60s", "--pid", strconv.Itoa(os.Getpid()))
	if time.Since(begin) > 30*time.Second {
		t.Error("waited for a dead helper")
	}
}

func TestWatchWithoutProcess(t *testing.T) {
	r := runJSON(t, "--ebpf", "--watch", "1s", "--proc", "netpath-doctor-no-such-process-zzz")
	if r.KernelTrace == nil || r.KernelTrace.ReasonCode != ktrace.ReasonProcessNotFound {
		t.Errorf("%+v", r.KernelTrace)
	}
}
