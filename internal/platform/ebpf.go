package platform

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

// HelperName is the optional, separately installed eBPF helper.
const HelperName = "netpath-doctor-ebpf"

const (
	helperReadyTimeout = 10 * time.Second
	helperStopTimeout  = 5 * time.Second
	// maxTraceEvents bounds the memory of a trace; the rest counts as lost.
	maxTraceEvents = 500_000
)

// TraceOptions controls one run of the helper.
type TraceOptions struct {
	// Helper is an explicit path. Empty means "next to this executable";
	// PATH is never searched.
	Helper string
	Mode   string // ktrace.ModeProbe or ktrace.ModeWatch
	PIDs   []int  // processes to follow in watch mode
	Limit  time.Duration
}

// Trace is one run of the helper. It never fails hard: when the helper cannot
// run, Stop returns a Capture without features that says why.
type Trace struct {
	cmd     *exec.Cmd
	stdin   io.Closer
	started time.Time
	done    chan struct{} // closed when the helper closed its stdout
	capture ktrace.Capture
	clean   bool // summary received
}

// StartTrace starts the helper and waits until every hook is attached, so that
// a probe started afterwards is covered from its first packet on.
func StartTrace(ctx context.Context, o TraceOptions) *Trace {
	if runtime.GOOS != "linux" {
		return failedTrace(ktrace.ReasonNotLinux, "eBPF needs Linux, this is "+runtime.GOOS)
	}
	return startTrace(ctx, o, helperReadyTimeout)
}

func failedTrace(reason, text string) *Trace {
	return &Trace{capture: ktrace.Capture{ReasonCode: reason, Err: text}}
}

func startTrace(ctx context.Context, o TraceOptions, readyTimeout time.Duration) *Trace {
	path, file, reason, err := openHelper(o.Helper, os.Geteuid() == 0)
	if err != nil {
		return failedTrace(reason, err.Error())
	}
	args := []string{"-protocol", strconv.Itoa(ktrace.ProtocolVersion), "-mode", o.Mode, "-limit", o.Limit.String()}
	if o.Mode == ktrace.ModeWatch {
		ids := make([]string, len(o.PIDs))
		for i, p := range o.PIDs {
			ids[i] = strconv.Itoa(p)
		}
		args = append(args, "-pids", strings.Join(ids, ","))
	}
	cmd := exec.Command(path, args...)
	if file != nil {
		// What was checked is what runs: the program is started from the
		// descriptor it was checked on, which the child inherits as fd 3.
		cmd = exec.Command("/proc/self/fd/3", args...)
		cmd.ExtraFiles = []*os.File{file}
	}
	cmd.Env = []string{} // it needs nothing from ours, which may hold credentials
	stdin, err := cmd.StdinPipe()
	if err != nil {
		if file != nil {
			file.Close()
		}
		return failedTrace(ktrace.ReasonLoadFailed, err.Error())
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		if file != nil {
			file.Close()
		}
		return failedTrace(ktrace.ReasonLoadFailed, err.Error())
	}
	if err := cmd.Start(); err != nil {
		if file != nil {
			file.Close()
		}
		reason := ktrace.ReasonLoadFailed
		if errors.Is(err, fs.ErrPermission) {
			reason = ktrace.ReasonNoPermission
		}
		return failedTrace(reason, "cannot start the helper: "+err.Error())
	}
	if file != nil {
		file.Close()
	}
	t := &Trace{cmd: cmd, stdin: stdin, done: make(chan struct{})}
	first := make(chan ktrace.Message, 1)
	go t.read(stdout, first)

	timer := time.NewTimer(readyTimeout)
	defer timer.Stop()
	select {
	case m, ok := <-first:
		switch {
		case !ok:
			reason, err = ktrace.ReasonHelperExited, errors.New("the helper exited before it was ready")
		case m.Type == ktrace.TypeError:
			reason, err = ktrace.KnownReason(m.ReasonCode), errors.New(oneLine(m.Error))
		case m.Type != ktrace.TypeReady || m.Protocol != ktrace.ProtocolVersion:
			reason = ktrace.ReasonVersionMismatch
			err = fmt.Errorf("the helper speaks protocol %d, this version needs %d", m.Protocol, ktrace.ProtocolVersion)
		case len(m.Features) == 0:
			reason, err = ktrace.ReasonLoadFailed, errors.New("the helper attached nothing")
		default:
			t.started = time.Now()
			return t
		}
	case <-timer.C:
		reason, err = ktrace.ReasonTimeout, fmt.Errorf("the helper was not ready after %v", readyTimeout)
	case <-ctx.Done():
		reason, err = ktrace.ReasonTimeout, ctx.Err()
	}
	t.kill()
	return failedTrace(reason, err.Error())
}

// read consumes the stream until the helper closes it. The first message goes
// to first; the capture belongs to this goroutine until done is closed.
func (t *Trace) read(r io.Reader, first chan<- ktrace.Message) {
	defer close(t.done)
	br := bufio.NewReaderSize(r, 64*1024)
	line, err := br.ReadBytes('\n')
	var m ktrace.Message
	if err != nil || json.Unmarshal(line, &m) != nil {
		close(first)
		return
	}
	for _, want := range ktrace.Features {
		for _, have := range m.Features {
			if have == want {
				t.capture.Features = append(t.capture.Features, want)
			}
		}
	}
	if m.ReasonCode != "" {
		t.capture.ReasonCode, t.capture.Err = ktrace.KnownReason(m.ReasonCode), oneLine(m.Error)
	}
	first <- m
	for {
		line, err := br.ReadBytes('\n')
		if len(line) == 0 && err != nil {
			return // the end of the stream
		}
		// Beyond the cap an event only counts: decoding it would cost more
		// than keeping it.
		if len(t.capture.Events) >= maxTraceEvents && bytes.Contains(line, eventType) {
			t.capture.Lost++
			if err != nil {
				return
			}
			continue
		}
		var m ktrace.Message
		if json.Unmarshal(line, &m) != nil {
			// Something that is not our protocol: nothing after it can be
			// trusted.
			_, _ = io.Copy(io.Discard, br)
			return
		}
		switch {
		case m.Type == ktrace.TypeEvent && m.Event != nil:
			if len(t.capture.Events) >= maxTraceEvents {
				t.capture.Lost++
				break
			}
			t.capture.Events = append(t.capture.Events, *m.Event)
		case m.Type == ktrace.TypeSummary:
			t.clean = true
			t.capture.Lost += m.Lost
			t.capture.Unparsed += m.Unparsed
			t.capture.End = m.Now
		case m.Type == ktrace.TypeError:
			t.capture.ReasonCode, t.capture.Err = ktrace.KnownReason(m.ReasonCode), oneLine(m.Error)
		}
		if err != nil {
			return
		}
	}
}

// eventType marks the lines of the stream that carry an event.
var eventType = []byte(`"type":"event"`)

// Running reports whether the helper got ready.
func (t *Trace) Running() bool { return t.cmd != nil }

// Done is closed when the helper ends on its own. It is nil, and therefore
// blocks forever, when the helper never ran.
func (t *Trace) Done() <-chan struct{} { return t.done }

// Stop ends the trace and returns everything it saw.
func (t *Trace) Stop() ktrace.Capture {
	if t.cmd == nil {
		return t.capture
	}
	window := float64(time.Since(t.started).Microseconds()) / 1000
	early := false
	select {
	case <-t.done:
		early = true // ended before it was asked to: the window is not covered
	default:
	}
	_ = t.stdin.Close()
	timer := time.NewTimer(helperStopTimeout)
	defer timer.Stop()
	hung := false
	select {
	case <-t.done:
	case <-timer.C:
		hung = true
	}
	t.kill()
	t.cmd = nil
	c := &t.capture
	c.WindowMs = window
	switch {
	case hung:
		c.ReasonCode, c.Err = ktrace.ReasonTimeout, "the helper did not stop in time"
	case early || !t.clean:
		if c.ReasonCode != ktrace.ReasonTimeout {
			c.ReasonCode, c.Err = ktrace.ReasonHelperExited, "the helper ended early"
		}
	}
	return *c
}

// kill makes sure that the process is gone and reaped. The kernel removes its
// programs and maps with it.
func (t *Trace) kill() {
	_ = t.stdin.Close()
	select {
	case <-t.done:
	default:
		_ = t.cmd.Process.Kill()
		<-t.done
	}
	// It closed its stdout; give it a moment to exit by itself.
	timer := time.AfterFunc(time.Second, func() { _ = t.cmd.Process.Kill() })
	_ = t.cmd.Wait()
	timer.Stop()
}

// findHelper returns the real path of the helper. With checkOwner, which is
// used when we run as root, a file that somebody else could have written is
// refused: starting it would hand them root.
func findHelper(explicit string, checkOwner bool) (path, reason string, err error) {
	path = explicit
	if path == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", ktrace.ReasonHelperNotFound, err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return "", ktrace.ReasonHelperNotFound, err
		}
		path = filepath.Join(filepath.Dir(exe), HelperName)
	}
	if path, err = filepath.Abs(path); err != nil {
		return "", ktrace.ReasonHelperNotFound, err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		reason = ktrace.ReasonHelperNotFound
		if errors.Is(err, fs.ErrPermission) {
			reason = ktrace.ReasonNoPermission
		} else {
			err = fmt.Errorf("%s does not exist", path)
		}
		return "", reason, err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", ktrace.ReasonHelperNotFound, err
	}
	if !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return "", ktrace.ReasonHelperNotFound, fmt.Errorf("%s is not an executable file", real)
	}
	if checkOwner {
		if err := onlyRootCanReplace(real); err != nil {
			return "", ktrace.ReasonHelperUntrusted, err
		}
	}
	return real, "", nil
}

// openHelper finds the helper and, with bind, opens it and checks the opened
// file: the program is then started from that descriptor, so that what was
// checked is what runs.
func openHelper(explicit string, bind bool) (path string, file *os.File, reason string, err error) {
	path, reason, err = findHelper(explicit, bind)
	if err != nil {
		return "", nil, reason, err
	}
	if !bind {
		return path, nil, "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return "", nil, ktrace.ReasonNoPermission, err
		}
		return "", nil, ktrace.ReasonHelperNotFound, err
	}
	if err := onlyRootCanRun(f); err != nil {
		f.Close()
		return "", nil, ktrace.ReasonHelperUntrusted, err
	}
	return path, f, "", nil
}

// onlyRootCanRun checks the opened helper itself, which may be another file
// than the one the path pointed to a moment ago.
func onlyRootCanRun(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if uid, ok := ownerOf(fi); !ok || uid != 0 || fi.Mode()&0o022 != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must belong to root and must not be writable by others", f.Name())
	}
	if fi.Mode()&0o111 == 0 {
		return fmt.Errorf("%s is not an executable file", f.Name())
	}
	return nil
}

// onlyRootCanReplace checks the file and every directory above it: as root we
// only start a program that nobody else could have put in its place.
func onlyRootCanReplace(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if uid, ok := ownerOf(fi); !ok || uid != 0 || fi.Mode()&0o022 != 0 {
		return fmt.Errorf("%s must belong to root and must not be writable by others", path)
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		uid, ok := ownerOf(fi)
		if !ok || !onlyRootCanChange(uid, fi.Mode()) {
			return fmt.Errorf("%s is in %s, which users other than root can change", path, dir)
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// onlyRootCanChange reports whether a directory with this owner and mode can
// only be changed by root: either nobody else may write it, or it is sticky,
// so that only the owner of an entry may replace it. Members of a group that
// may write can replace the entries of the directory, whatever that group is.
func onlyRootCanChange(uid int, mode fs.FileMode) bool {
	if uid != 0 {
		return false
	}
	if mode&0o022 == 0 {
		return true
	}
	return mode&fs.ModeSticky != 0
}

// oneLine keeps a message of the helper printable and short.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return strings.TrimSpace(s)
}
