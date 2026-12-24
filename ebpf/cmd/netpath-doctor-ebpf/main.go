//go:build linux

// Command netpath-doctor-ebpf is the optional kernel observer of
// netpath-doctor. It is started by netpath-doctor --ebpf, writes the stream
// described in internal/ktrace to stdout and stops when its stdin is closed.
//
// It may carry file capabilities, so it treats its caller as untrusted: it
// accepts no filter expression, no object file and no output path, and it only
// reports connections of processes that belong to the real user.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/ebpf/internal/tracer"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

// version is stamped at build time.
var version = "dev"

const (
	maxLimit = 5 * time.Minute
	maxPIDs  = 1024
	// revalidate is how often the followed processes are checked again.
	revalidate = 200 * time.Millisecond
)

type request struct {
	protocol int
	mode     string
	pids     []int
	limit    time.Duration
}

func parse(args []string, stderr io.Writer) (*request, bool, error) {
	fs := flag.NewFlagSet("netpath-doctor-ebpf", flag.ContinueOnError)
	fs.SetOutput(stderr)
	r := &request{}
	fs.IntVar(&r.protocol, "protocol", 0, "protocol version of the caller")
	fs.StringVar(&r.mode, "mode", "", "probe: follow the parent process; watch: follow -pids")
	pids := fs.String("pids", "", "comma separated processes to follow")
	fs.DurationVar(&r.limit, "limit", time.Minute, "hard time limit")
	show := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return nil, false, err
	}
	if *show {
		return nil, true, nil
	}
	if fs.NArg() != 0 {
		return nil, false, errors.New("unexpected argument")
	}
	if r.protocol != ktrace.ProtocolVersion {
		return nil, false, &tracer.Failure{Reason: ktrace.ReasonVersionMismatch,
			Text: fmt.Sprintf("the helper speaks protocol %d, the caller asked for %d", ktrace.ProtocolVersion, r.protocol)}
	}
	if r.limit <= 0 || r.limit > maxLimit {
		return nil, false, fmt.Errorf("-limit must be between 0 and %v", maxLimit)
	}
	switch r.mode {
	case ktrace.ModeProbe:
		if *pids != "" {
			return nil, false, errors.New("-mode probe takes no -pids")
		}
		r.pids = []int{os.Getppid()}
	case ktrace.ModeWatch:
		for _, s := range strings.Split(*pids, ",") {
			n, err := strconv.ParseInt(s, 10, 32)
			if err != nil || n <= 0 {
				return nil, false, errors.New("-mode watch needs -pids")
			}
			r.pids = append(r.pids, int(n))
		}
		if len(r.pids) > maxPIDs {
			return nil, false, fmt.Errorf("at most %d processes", maxPIDs)
		}
	default:
		return nil, false, errors.New("-mode must be probe or watch")
	}
	return r, false, nil
}

func main() {
	// The stream is not redacted, so it is never shown to a person.
	if _, err := unix.IoctlGetTermios(int(os.Stdout.Fd()), unix.TCGETS); err == nil && !versionOnly(os.Args[1:]) {
		fmt.Fprintln(os.Stderr, "netpath-doctor-ebpf is started by netpath-doctor --ebpf; run that instead")
		os.Exit(2)
	}
	// Signals are caught before anything is loaded.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, stop))
}

func versionOnly(args []string) bool {
	return len(args) == 1 && strings.TrimLeft(args[0], "-") == "version"
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, stop <-chan os.Signal) int {
	buf := bufio.NewWriterSize(stdout, 64*1024)
	enc := json.NewEncoder(buf)
	send := func(m ktrace.Message) error {
		if err := enc.Encode(m); err != nil {
			return err
		}
		return buf.Flush()
	}
	fail := func(err error) int {
		f := tracer.Classify(err)
		_ = send(ktrace.Message{Type: ktrace.TypeError, Protocol: ktrace.ProtocolVersion, ReasonCode: f.Reason, Error: f.Text})
		return 1
	}
	req, show, err := parse(args, stderr)
	switch {
	case show:
		fmt.Fprintln(stdout, "netpath-doctor-ebpf", version)
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case err != nil:
		return fail(err)
	}

	host, uid := tracer.Host{}, os.Getuid()
	if f := host.Check(); f != nil {
		return fail(f)
	}
	pids, foreign := host.Owned(req.pids, uid)
	if len(pids) == 0 {
		if foreign > 0 {
			return fail(&tracer.Failure{Reason: ktrace.ReasonNoPermission, Text: "the process belongs to another user"})
		}
		return fail(&tracer.Failure{Reason: ktrace.ReasonProcessNotFound, Text: "no such process"})
	}
	// The instance of every process is remembered: a PID that is reused, or a
	// process that changes its credentials, is not followed any more.
	starts := map[int]uint64{}
	for _, pid := range pids {
		start, ok := host.Start(pid)
		if !ok {
			return fail(&tracer.Failure{Reason: ktrace.ReasonProcessNotFound, Text: "no such process"})
		}
		starts[pid] = start
	}
	// Kernels before 5.11 charge maps to this limit. It only affects us.
	_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY})
	t, err := tracer.Open(tracer.Config{Mode: req.mode, PIDs: pids, Starts: starts, UID: uid})
	if err != nil {
		return fail(err)
	}
	defer t.Close()

	ready := ktrace.Message{Type: ktrace.TypeReady, Protocol: ktrace.ProtocolVersion, Features: t.Features()}
	if err := t.Missing(); err != nil {
		f := tracer.Classify(err)
		ready.ReasonCode, ready.Error = f.Reason, f.Text
	} else if foreign > 0 {
		ready.ReasonCode = ktrace.ReasonNoPermission
		ready.Error = fmt.Sprintf("%d of %d processes belong to another user and are not followed", foreign, foreign+len(pids))
	}
	if err := send(ready); err != nil {
		return 1
	}

	// Every so often the followed processes are checked again: one that is
	// gone, that was replaced by another process with the same PID, or that
	// changed its credentials is not followed any more.
	var next time.Time
	check := func() {
		if now := time.Now(); now.After(next) {
			next = now.Add(revalidate)
			for pid, start := range starts {
				if !host.Still(pid, start, uid) {
					_ = t.Unfollow(pid)
					delete(starts, pid)
				}
			}
		}
	}
	idle := func() error {
		check()
		return buf.Flush()
	}

	eof := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, stdin); close(eof) }()
	read := make(chan error, 1)
	go func() {
		// One write per event would cost more than observing it.
		read <- t.Read(func(e *ktrace.Event) error {
			check()
			return enc.Encode(ktrace.Message{Type: ktrace.TypeEvent, Event: e})
		}, idle)
	}()

	limit := time.NewTimer(req.limit)
	defer limit.Stop()
	var expired bool
	select {
	case <-stop:
	case <-eof:
	case <-limit.C:
		expired = true
	case err := <-read:
		if err == nil {
			err = errors.New("the ring buffer closed early")
		}
		return fail(err)
	}
	if err := t.Detach(); err != nil {
		return fail(fmt.Errorf("detach: %w", err))
	}
	if err := <-read; err != nil {
		return fail(err)
	}
	lost, err := t.Lost()
	if err != nil {
		return fail(fmt.Errorf("lost counter: %w", err))
	}
	unparsed, err := t.Unparsed()
	if err != nil {
		return fail(fmt.Errorf("unparsed counter: %w", err))
	}
	if expired {
		return fail(&tracer.Failure{Reason: ktrace.ReasonTimeout, Text: "the hard time limit of the helper was reached"})
	}
	var now unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &now)
	if err := send(ktrace.Message{Type: ktrace.TypeSummary, Lost: lost, Unparsed: unparsed, Now: now.Nano()}); err != nil {
		return 1
	}
	return 0
}
