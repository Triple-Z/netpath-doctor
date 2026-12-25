package cli

import (
	"context"
	"errors"
	"flag"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/platform"
)

const (
	// maxWatch bounds --watch: this is a diagnosis, not a monitor.
	maxWatch = 60 * time.Second
	// traceMargin is added to the hard limit of the helper, which only matters
	// when we cannot stop it ourselves.
	traceMargin   = 30 * time.Second
	maxTraceLimit = 5 * time.Minute
)

// registerTraceFlags adds the switches of the optional kernel trace.
func registerTraceFlags(fs *flag.FlagSet, o *Options, lang i18n.Lang) {
	fs.BoolVar(&o.EBPF, "ebpf", false, i18n.T(lang, i18n.MsgFlagEBPF))
	fs.StringVar(&o.EBPFHelper, "ebpf-helper", "", i18n.T(lang, i18n.MsgFlagEBPFHelper))
	fs.DurationVar(&o.Watch, "watch", 0, i18n.T(lang, i18n.MsgFlagWatch))
}

// checkTraceFlags rejects combinations that would silently do nothing. Every
// other problem with the trace degrades and never changes the exit code.
func checkTraceFlags(fs *flag.FlagSet, o *Options) error {
	watch := false
	fs.Visit(func(f *flag.Flag) { watch = watch || f.Name == "watch" })
	process := o.PID != 0 || o.Proc != ""
	switch {
	case o.EBPFHelper != "" && !o.EBPF:
		return errors.New(i18n.T(o.Lang, i18n.MsgErrHelperNeedsEBPF))
	case watch && (!o.EBPF || !process):
		return errors.New(i18n.T(o.Lang, i18n.MsgErrWatchUsage))
	case watch && (o.Watch <= 0 || o.Watch > maxWatch):
		return errors.New(i18n.T(o.Lang, i18n.MsgErrWatchRange, i18n.Vars{"max": maxWatch.String()}))
	case o.EBPF && process && !watch:
		return errors.New(i18n.T(o.Lang, i18n.MsgErrEBPFNeedsWatch))
	}
	return nil
}

// kernelTracer is a running helper; tests replace it.
type kernelTracer interface {
	Running() bool
	Done() <-chan struct{}
	Stop() ktrace.Capture
}

var (
	startTrace = func(ctx context.Context, o platform.TraceOptions) kernelTracer {
		return platform.StartTrace(ctx, o)
	}
	socketCookie = platform.SocketCookie
)

// probeTrace follows our own TCP probes. The nil value is "no --ebpf": every
// method is then a no-op and the probes run exactly as without this file.
type probeTrace struct {
	tracer kernelTracer

	mu       sync.Mutex
	attempts []ktrace.Attempt
}

func startProbeTrace(ctx context.Context, opts *Options) *probeTrace {
	if !opts.EBPF {
		return nil
	}
	return &probeTrace{tracer: startTrace(ctx, platform.TraceOptions{
		Helper: opts.EBPFHelper, Mode: ktrace.ModeProbe,
		Limit: min(2*max(opts.Timeout, 0)+traceMargin, maxTraceLimit),
	})}
}

// control returns the dialer hook that records which sockets are ours.
func (p *probeTrace) control(mode string) func(network, address string, c syscall.RawConn) error {
	if p == nil || !p.tracer.Running() {
		return nil
	}
	return func(_, address string, c syscall.RawConn) error {
		var cookie uint64
		_ = c.Control(func(fd uintptr) { cookie = socketCookie(fd) })
		p.mu.Lock()
		defer p.mu.Unlock()
		p.attempts = append(p.attempts, ktrace.Attempt{Cookie: cookie, Mode: mode, Requested: address})
		return nil
	}
}

// finish stops the trace and adds it to the report. It is called right after
// the TCP probes, so the per-packet hooks are gone before anything else runs.
func (p *probeTrace) finish(ctx context.Context, col platform.Collector, rep *model.Report) {
	if p == nil {
		return
	}
	c := p.tracer.Stop()
	p.mu.Lock()
	defer p.mu.Unlock()
	attempts := p.attempts
	if attempts == nil {
		attempts = []ktrace.Attempt{}
	}
	rep.KernelTrace = ktrace.Report(c, attempts, interfaceName())
	for _, f := range rep.KernelTrace.Flows {
		// The rules need the kind of the interface that was really used.
		for _, name := range []string{f.EgressIface, f.ReplyIface} {
			if name == "" || hasInterface(rep.Interfaces, name) {
				continue
			}
			if ifc, err := col.Interface(ctx, name); err == nil && ifc != nil {
				rep.Interfaces = append(rep.Interfaces, *ifc)
			}
		}
	}
}

// interfaceName resolves and remembers interface indexes.
func interfaceName() func(int) string {
	names := map[int]string{}
	return func(index int) string {
		name, ok := names[index]
		if !ok {
			if ifc, err := net.InterfaceByIndex(index); err == nil {
				name = ifc.Name
			}
			names[index] = name
		}
		return name
	}
}

// startWatch follows existing processes. It is started before the socket
// snapshot is taken, so that no connection falls between the two.
func startWatch(ctx context.Context, opts *Options, pids []int) kernelTracer {
	if !opts.EBPF {
		return nil
	}
	return startTrace(ctx, platform.TraceOptions{
		Helper: opts.EBPFHelper, Mode: ktrace.ModeWatch, PIDs: pids, Limit: opts.Watch + traceMargin,
	})
}

// finishWatch waits for the end of the window and adds the result.
func finishWatch(ctx context.Context, tr kernelTracer, window time.Duration, rep *model.Report) {
	if tr == nil {
		return
	}
	if tr.Running() {
		timer := time.NewTimer(window)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-tr.Done():
		case <-ctx.Done():
		}
	}
	rep.KernelTrace = ktrace.Report(tr.Stop(), nil, interfaceName())
}

// noProcessToWatch records why --watch did not run.
func noProcessToWatch(rep *model.Report, opts *Options) {
	if opts.EBPF {
		rep.KernelTrace = ktrace.Report(ktrace.Capture{ReasonCode: ktrace.ReasonProcessNotFound, Err: rep.Process.Err}, nil, nil)
	}
}
