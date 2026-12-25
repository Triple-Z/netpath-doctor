//go:build linux

package integration

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/ebpf/internal/tracer"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// helper starts netpath-doctor-ebpf directly.
type helper struct {
	cmd   *exec.Cmd
	stdin io.Closer
	dec   *json.Decoder
	ready ktrace.Message
}

func start(t *testing.T, args ...string) *helper {
	t.Helper()
	c := exec.Command(filepath.Join(binDir, "netpath-doctor-ebpf"), append([]string{"-protocol", "1"}, args...)...)
	in, err := c.StdinPipe()
	must(t, err)
	out, err := c.StdoutPipe()
	must(t, err)
	c.Stderr = os.Stderr
	must(t, c.Start())
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	h := &helper{cmd: c, stdin: in, dec: json.NewDecoder(bufio.NewReader(out))}
	must(t, h.dec.Decode(&h.ready))
	return h
}

func (h *helper) finish(t *testing.T) (events []ktrace.Event, sum ktrace.Message) {
	t.Helper()
	h.stdin.Close()
	for {
		var m ktrace.Message
		must(t, h.dec.Decode(&m))
		if m.Type != ktrace.TypeEvent {
			return events, m
		}
		events = append(events, *m.Event)
	}
}

// Both modes load on this kernel with every feature.
func TestLoad(t *testing.T) {
	for _, args := range [][]string{{"-mode", "probe"}, {"-mode", "watch", "-pids", fmt.Sprint(os.Getpid())}} {
		h := start(t, args...)
		if h.ready.Type != ktrace.TypeReady || h.ready.ReasonCode != "" || len(h.ready.Features) != len(ktrace.WantedFeatures(args[1])) {
			t.Fatalf("%v: %+v", args, h.ready)
		}
		if _, sum := h.finish(t); sum.Type != ktrace.TypeSummary || sum.Lost != 0 || sum.Now == 0 {
			t.Errorf("%v: %+v", args, sum)
		}
	}
}

// loaded returns our programs and every map they use, including the unnamed
// ones the library creates for constants.
func loaded(t *testing.T) (progs []string, maps []ebpf.MapID) {
	t.Helper()
	for id := ebpf.ProgramID(0); ; {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		must(t, err)
		id = next
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		if i, err := p.Info(); err == nil && strings.HasPrefix(i.Name, "npd_") {
			progs = append(progs, i.Name)
			ids, _ := i.MapIDs()
			maps = append(maps, ids...)
		}
		p.Close()
	}
}

func mapsLeft(ids []ebpf.MapID) (n int) {
	for _, id := range ids {
		if m, err := ebpf.NewMapFromID(id); err == nil {
			n++
			m.Close()
		}
	}
	return
}

// waitLoaded blocks until n of our programs are loaded and attached: how long
// that takes differs a lot between real and emulated machines.
func waitLoaded(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < 3000; i++ {
		if p, _ := loaded(t); len(p) == n {
			time.Sleep(200 * time.Millisecond)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d programs were not loaded", n)
}

// onceLoaded calls f as soon as n of our programs are loaded: how long that
// takes differs a lot between real and emulated machines.
func onceLoaded(t *testing.T, n int, f func()) {
	go func() {
		for i := 0; i < 3000; i++ {
			if p, _ := loaded(t); len(p) == n {
				time.Sleep(200 * time.Millisecond) // loaded, but maybe not attached yet
				f()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
}

// gone runs stop and waits until neither a program nor a map is left.
func gone(t *testing.T, programs int, stop func()) {
	t.Helper()
	progs, maps := loaded(t)
	if len(progs) != programs || len(maps) == 0 {
		t.Fatalf("want %d programs while running, got %v with maps %v", programs, progs, maps)
	}
	begin := time.Now()
	stop()
	for time.Since(begin) < 10*time.Second {
		if progs, _ := loaded(t); len(progs) == 0 && mapsLeft(maps) == 0 {
			t.Logf("gone after %v", time.Since(begin).Round(time.Millisecond))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	progs, _ = loaded(t)
	t.Errorf("left behind: %v and %d maps", progs, mapsLeft(maps))
}

func TestCleanupHelper(t *testing.T) {
	probe := []string{"-mode", "probe"}
	t.Run("stdin", func(t *testing.T) {
		h := start(t, probe...)
		gone(t, 4, func() { h.stdin.Close() })
	})
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGKILL} {
		t.Run(sig.String(), func(t *testing.T) {
			h := start(t, probe...)
			gone(t, 4, func() { must(t, h.cmd.Process.Signal(sig)) })
		})
	}
	t.Run("time limit", func(t *testing.T) {
		h := start(t, "-mode", "probe", "-limit", "1s")
		gone(t, 4, func() {})
		var m ktrace.Message
		if err := h.dec.Decode(&m); err != nil || m.ReasonCode != ktrace.ReasonTimeout {
			t.Errorf("%+v %v", m, err)
		}
	})
	t.Run("watch", func(t *testing.T) {
		h := start(t, "-mode", "watch", "-pids", fmt.Sprint(os.Getpid()))
		// Never a per-packet hook while watching a process.
		if progs, _ := loaded(t); len(progs) != 1 || progs[0] != "npd_state" {
			t.Errorf("watch mode loaded %v", progs)
		}
		gone(t, 1, func() { h.stdin.Close() })
	})
}

// The same for every way in which netpath-doctor itself can end.
func TestCleanupDoctor(t *testing.T) {
	begin := func(t *testing.T, timeout string) *exec.Cmd {
		t.Helper()
		// Per subtest: each one runs on a thread of its own.
		l := newLab(t)
		l.nftDrop(l.b, nftables.ChainHookInput, 7100) // keeps the trace open
		c := doctor("--ebpf", "--no-http", "--timeout", timeout, serverIP+":7100")
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var out bytes.Buffer
		c.Stdout, c.Stderr = &out, &out
		must(t, c.Start())
		t.Cleanup(func() { _ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL); _ = c.Wait() })
		for i := 0; i < 1000; i++ {
			if p, _ := loaded(t); len(p) == 4 {
				return c
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = c.Wait()
		t.Fatalf("the helper did not start: %s", out.String())
		return nil
	}
	t.Run("normal exit", func(t *testing.T) {
		c := begin(t, "2s")
		gone(t, 4, func() { must(t, c.Wait()) })
	})
	t.Run("ctrl-c", func(t *testing.T) { // reaches the whole foreground group
		c := begin(t, "60s")
		gone(t, 4, func() { must(t, syscall.Kill(-c.Process.Pid, syscall.SIGINT)) })
	})
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		t.Run(sig.String(), func(t *testing.T) {
			c := begin(t, "60s")
			gone(t, 4, func() { must(t, c.Process.Signal(sig)) })
		})
	}
}

// connector starts a process that opens connections once told to.
func connector(t *testing.T, uid uint32, jobs string) (pid int, run func()) {
	t.Helper()
	return connectorAs(t, uid, uid, jobs, "")
}

// connectorAs starts such a process with a group of its own and, with setuid,
// makes it exec a set-uid copy of itself before it connects: the PID stays,
// the real UID stays, the other UIDs become root.
func connectorAs(t *testing.T, uid, gid uint32, jobs, setuid string) (pid int, run func()) {
	t.Helper()
	self, err := os.Executable()
	must(t, err)
	b, err := os.ReadFile(self)
	must(t, err)
	exe := filepath.Join(binDir, "connector")
	if _, err := os.Stat(exe); err != nil { // the original may be out of reach for uid
		must(t, os.WriteFile(exe, b, 0o755))
	}
	c := exec.Command(exe)
	c.Dir = "/"
	c.Env = []string{"NPD_ROLE=connect", "NPD_CONNECT=" + jobs, "NPD_SETUID=" + setuid}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	in, err := c.StdinPipe()
	must(t, err)
	must(t, c.Start())
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	return c.Process.Pid, func() { _, _ = in.Write([]byte("x")) }
}

func TestWatchShortConnections(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7201)
	const good, bad = 200, 5
	pid, run := connector(t, 0, fmt.Sprintf("%s 7201 %d;%s 7202 %d", serverIP, good, serverIP, bad))
	_, noise := connector(t, 0, serverIP+" 7201 50")
	onceLoaded(t, 1, func() { noise(); run() })
	r := report(t, doctor("--ebpf", "--watch", "8s", "--pid", fmt.Sprint(pid)))
	kt := r.KernelTrace
	if kt == nil || kt.Status != "ok" {
		t.Fatalf("%+v", kt)
	}
	n := map[string]int{}
	for _, f := range kt.Flows {
		if f.PID != pid || !strings.HasPrefix(f.LocalAddr, clientIP+":") || !strings.HasPrefix(f.RemoteAddr, serverIP+":") || !f.SameNetNS {
			t.Fatalf("wrong attribution: %+v", f)
		}
		n[f.Outcome]++
	}
	if len(kt.Flows) > good+bad {
		t.Errorf("%d flows: %v", len(kt.Flows), n)
	}
	if kt.LostEvents != 0 { // complete, or an honest number: never silent
		t.Logf("%d flows, lost %d events", len(kt.Flows), kt.LostEvents)
		return
	}
	if len(kt.Flows) != good+bad || n["refused"] != bad || n["closed"] != good {
		t.Errorf("%d flows: %v", len(kt.Flows), n)
	}
	if f := finding(r, "PROC_CONN_FAILURES"); f == nil || !strings.Contains(f.Detail, fmt.Sprintf("%d of %d", bad, good+bad)) {
		t.Errorf("%+v", f)
	}
}

// A full buffer is reported and takes the "not seen" conclusions away.
func TestLossIsReported(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7203)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeWatch, PIDs: []int{os.Getpid()}, RingBytes: uint32(os.Getpagesize())})
	must(t, err)
	defer tr.Close()
	for i := 0; i < 300; i++ {
		must(t, connect(serverIP, 7203, 5*time.Second))
	}
	must(t, tr.Detach())
	c := ktrace.Capture{Features: tr.Features()}
	must(t, tr.Read(func(e *ktrace.Event) error { c.Events = append(c.Events, *e); return nil }, func() error { return nil }))
	c.Lost, err = tr.Lost()
	must(t, err)
	t.Logf("%d events, %d lost", len(c.Events), c.Lost)
	if c.Lost == 0 || len(c.Events) == 0 {
		t.Error("the overflow went unreported")
	}
	if ktrace.CanProveAbsence(ktrace.Report(c, nil, func(int) string { return "" }), ktrace.FeatureTCPState) {
		t.Error("absence must not be provable after a loss")
	}
}

// setcap writes the file capability xattr, as setcap(8) does.
func setcap(t *testing.T, path string, caps ...uint) {
	t.Helper()
	var low, high uint32
	for _, c := range caps {
		if c < 32 {
			low |= 1 << c
		} else {
			high |= 1 << (c - 32)
		}
	}
	b := binary.LittleEndian.AppendUint32(nil, 0x02000001) // revision 2, effective
	for _, v := range []uint32{low, 0, high, 0} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	must(t, unix.Setxattr(path, "security.capability", b, 0))
}

const nobody = 65534

func asNobody(c *exec.Cmd) *exec.Cmd {
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	return c
}

// An ordinary user needs a helper with CAP_BPF and CAP_PERFMON, nothing else.
func TestUnprivilegedUser(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(binDir, "netpath-doctor-ebpf"))
	must(t, err)
	for _, tc := range []struct {
		name   string
		caps   []uint
		status string
	}{
		{"bpf+perfmon", []uint{unix.CAP_BPF, unix.CAP_PERFMON}, "ok"},
		{"bpf", []uint{unix.CAP_BPF}, "unavailable"},
		{"none", nil, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			l.listen(l.b, serverIP, 7301)
			// File capabilities have no effect on a file system mounted nosuid,
			// as /tmp may be.
			dir := filepath.Join(binDir, "suid")
			must(t, os.MkdirAll(dir, 0o755))
			must(t, unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=755"))
			h := filepath.Join(dir, "helper-"+tc.name)
			must(t, os.WriteFile(h, b, 0o755))
			if tc.caps != nil {
				setcap(t, h, tc.caps...)
			}
			r := report(t, asNobody(doctor("--ebpf", "--ebpf-helper", h, "--no-http", serverIP+":7301")))
			kt := r.KernelTrace
			if kt == nil || kt.Status != tc.status || (tc.status != "ok" && kt.ReasonCode != ktrace.ReasonNoPermission) {
				t.Fatalf("%+v", kt)
			}
			if !r.Probes.TCP[0].OK {
				t.Error("the probe itself must not be affected")
			}
			if tc.status != "ok" {
				return
			}
			// The capabilities do not open other users' processes.
			own, run := connector(t, nobody, serverIP+" 7301 3")
			onceLoaded(t, 1, run)
			r = report(t, asNobody(doctor("--ebpf", "--ebpf-helper", h, "--watch", "3s", "--pid", fmt.Sprint(own))))
			if len(r.KernelTrace.Flows) != 3 {
				t.Errorf("own process: %+v", r.KernelTrace)
			}
			r = report(t, asNobody(doctor("--ebpf", "--ebpf-helper", h, "--watch", "1s", "--pid", fmt.Sprint(os.Getpid()))))
			if r.KernelTrace.Status != "unavailable" || r.KernelTrace.ReasonCode != ktrace.ReasonNoPermission {
				t.Errorf("foreign process: %+v", r.KernelTrace)
			}
		})
	}
}

// Connections of others to the very same target never show up in the stream.
func TestStreamHoldsOnlyOwnConnections(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7302)
	_, noise := connector(t, 0, serverIP+" 7302 200")
	h := start(t, "-mode", "probe")
	noise()
	for i := 0; i < 20; i++ {
		must(t, connect(serverIP, 7302, 5*time.Second))
	}
	time.Sleep(500 * time.Millisecond)
	ev, sum := h.finish(t)
	conns, opened, syn, reply := map[uint64]bool{}, 0, 0, 0
	for _, e := range ev {
		conns[e.Conn] = true
		switch {
		case e.Kind == ktrace.KindState && e.New == ktrace.StateSynSent:
			opened++
			if e.PID != os.Getpid() {
				t.Errorf("foreign connection: %+v", e)
			}
		case e.Kind == ktrace.KindTX && e.Flags&ktrace.FlagSYN != 0:
			syn++
		case e.Kind == ktrace.KindRX && e.Flags&ktrace.FlagSYN != 0:
			reply++
		}
	}
	if sum.Lost != 0 {
		t.Logf("lost %d", sum.Lost)
		return
	}
	if len(conns) != 20 || opened != 20 || syn != 20 || reply != 20 || sum.Lost != 0 {
		t.Errorf("connections=%d opened=%d syn=%d syn-ack=%d lost=%d", len(conns), opened, syn, reply, sum.Lost)
	}
}

func TestRefusals(t *testing.T) {
	t.Run("container", func(t *testing.T) {
		c := doctor("--ebpf", "--no-http", "--timeout", "1s", "127.0.0.1:1")
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
		if r := report(t, c); r.KernelTrace.ReasonCode != ktrace.ReasonPIDNamespace {
			t.Errorf("%+v", r.KernelTrace)
		}
	})
	t.Run("helper of another user", func(t *testing.T) {
		b, err := os.ReadFile(filepath.Join(binDir, "netpath-doctor-ebpf"))
		must(t, err)
		p := filepath.Join(binDir, "foreign")
		must(t, os.WriteFile(p, b, 0o755))
		must(t, os.Chown(p, nobody, 0))
		r := report(t, doctor("--ebpf", "--ebpf-helper", p, "--no-http", "--timeout", "1s", "127.0.0.1:1"))
		if r.KernelTrace.ReasonCode != ktrace.ReasonHelperUntrusted {
			t.Errorf("%+v", r.KernelTrace)
		}
	})
	t.Run("missing process", func(t *testing.T) {
		if h := start(t, "-mode", "watch", "-pids", "2147483646"); h.ready.ReasonCode != ktrace.ReasonProcessNotFound {
			t.Errorf("%+v", h.ready)
		}
	})
	t.Run("other protocol", func(t *testing.T) {
		if h := start(t, "-protocol", "2", "-mode", "probe"); h.ready.ReasonCode != ktrace.ReasonVersionMismatch {
			t.Errorf("%+v", h.ready)
		}
	})
}

// Under lockdown=confidentiality the reason is named; run last, by itself, on
// a machine that is thrown away: lockdown cannot be lowered again.
func TestLockdown(t *testing.T) {
	want := os.Getenv("NPD_LOCKDOWN")
	if want == "" {
		t.Skip("NPD_LOCKDOWN is not set")
	}
	must(t, os.WriteFile("/sys/kernel/security/lockdown", []byte(want), 0))
	l := newLab(t)
	l.listen(l.b, serverIP, 7401)
	r := report(t, doctor("--ebpf", "--no-http", serverIP+":7401"))
	if want == "integrity" && r.KernelTrace.Status != "ok" ||
		want == "confidentiality" && r.KernelTrace.ReasonCode != ktrace.ReasonLockdown {
		t.Errorf("%s: %+v", want, r.KernelTrace)
	}
	if !r.Probes.TCP[0].OK {
		t.Error("the probe itself must not be affected")
	}
}

// As root, a helper in a directory that a group may write is refused: every
// member of that group could put another program in its place. The same file
// in a directory only root can change is started.
func TestHelperInWritableDirectory(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(binDir, "netpath-doctor-ebpf"))
	must(t, err)
	for _, tc := range []struct {
		name string
		mode os.FileMode
		want string
	}{
		{"group writable", 0o775, ktrace.ReasonHelperUntrusted},
		{"root only", 0o755, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(binDir, strings.ReplaceAll(tc.name, " ", "-"))
			must(t, os.MkdirAll(dir, 0o755))
			must(t, os.Chmod(dir, tc.mode))
			h := filepath.Join(dir, "helper")
			must(t, os.WriteFile(h, b, 0o755))
			l := newLab(t)
			l.listen(l.b, serverIP, 7501)
			r := report(t, doctor("--ebpf", "--ebpf-helper", h, "--no-http", serverIP+":7501"))
			if r.KernelTrace == nil || r.KernelTrace.ReasonCode != tc.want {
				t.Errorf("%+v", r.KernelTrace)
			}
			if tc.want == "" && (r.KernelTrace.Status != "ok" || len(r.KernelTrace.Flows) != 1) {
				t.Errorf("%+v", r.KernelTrace)
			}
			if !r.Probes.TCP[0].OK {
				t.Error("the probe itself must not be affected")
			}
		})
	}
}

// An answer that arrived on a device which is gone when the report is written
// was still seen. The second probe waits for its timeout, so the device can be
// removed after the first handshake and before the report is built.
func TestReplyOnVanishedInterface(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7502)
	c := doctor("--ebpf", "--no-http", "--timeout", "2s", serverIP+":7502")
	c.Env = append(c.Env, "HTTPS_PROXY=http://198.51.100.77:9") // black hole
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	must(t, c.Start())
	waitLoaded(t, 4)
	time.Sleep(500 * time.Millisecond) // the direct handshake is done
	// The calling goroutine is locked to a thread of namespace a.
	k, err := netlink.LinkByIndex(l.a1)
	must(t, err)
	must(t, netlink.LinkDel(k))
	must(t, c.Wait())
	r := &model.Report{}
	must(t, json.Unmarshal(out.Bytes(), r))
	if r.KernelTrace == nil {
		t.Fatalf("no trace")
	}
	var direct *model.KernelFlow
	for i, f := range r.KernelTrace.Flows {
		if f.Mode == "direct" {
			direct = &r.KernelTrace.Flows[i]
		}
	}
	if direct == nil {
		t.Fatalf("%+v", r.KernelTrace.Flows)
	}
	if !direct.ReplySeen || direct.ReplyIface != "" || direct.ReplyIfIndex != l.a1 {
		t.Errorf("%+v", direct)
	}
	if finding(r, "KTRACE_SYN_NO_REPLY") != nil && direct.Outcome == ktrace.OutcomeTimeout {
		t.Error("the answer was not taken into account")
	}
}

// The filter is the user, not the group: a process of the caller in a group of
// its own is still its own.
func TestOwnProcessWithAnotherGroup(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7503)
	h := cappedHelper(t, "own-group")
	pid, run := connectorAs(t, nobody, 100, serverIP+" 7503 3", "")
	c := asNobody(doctor("--ebpf", "--ebpf-helper", h, "--watch", "3s", "--pid", fmt.Sprint(pid)))
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	must(t, c.Start())
	waitLoaded(t, 1)
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "Uid:") || strings.HasPrefix(line, "Gid:") {
				t.Logf("%s", line)
			}
		}
	}
	run()
	must(t, c.Wait())
	r := &model.Report{}
	must(t, json.Unmarshal(out.Bytes(), r))
	if len(r.KernelTrace.Flows) != 3 {
		t.Errorf("%+v", r.KernelTrace)
	}
}

// A process that execs a set-uid program keeps its real UID and is no longer
// the caller's: from then on nothing it does is reported.
func TestSetuidAfterStart(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7504)
	h := cappedHelper(t, "setuid")
	dir := filepath.Dir(h)
	self, err := os.Executable()
	must(t, err)
	b, err := os.ReadFile(self)
	must(t, err)
	su := filepath.Join(dir, "setuid-connector")
	must(t, os.WriteFile(su, b, 0o755))
	must(t, os.Chown(su, 0, 0))
	must(t, os.Chmod(su, 0o4755))
	pid, run := connectorAs(t, nobody, nobody, serverIP+" 7504 3", su)
	c := asNobody(doctor("--ebpf", "--ebpf-helper", h, "--watch", "4s", "--pid", fmt.Sprint(pid)))
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	must(t, c.Start())
	onceLoaded(t, 1, run)
	must(t, c.Wait())
	r := &model.Report{}
	must(t, json.Unmarshal(out.Bytes(), r))
	if r.KernelTrace == nil || r.KernelTrace.Status != "ok" || len(r.KernelTrace.Flows) != 0 {
		t.Errorf("%+v", r.KernelTrace)
	}
}

// cappedHelper is a copy of the helper with CAP_BPF and CAP_PERFMON on a file
// system that keeps file capabilities.
func cappedHelper(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(binDir, "netpath-doctor-ebpf"))
	must(t, err)
	dir := filepath.Join(binDir, "suid-"+name)
	must(t, os.MkdirAll(dir, 0o755))
	must(t, unix.Mount("tmpfs", dir, "tmpfs", 0, "mode=755"))
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	h := filepath.Join(dir, "helper")
	must(t, os.WriteFile(h, b, 0o755))
	setcap(t, h, unix.CAP_BPF, unix.CAP_PERFMON)
	return h
}
