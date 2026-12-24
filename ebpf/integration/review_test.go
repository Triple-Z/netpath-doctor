//go:build linux

package integration

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/ebpf/bpf"
	"github.com/Triple-Z/netpath-doctor/ebpf/internal/tracer"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

// dial opens a connection and returns its descriptor, still open.
func dial(t *testing.T, ip string, port int) int {
	t.Helper()
	fd, err := unix.Socket(ipDomain(ip), unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	must(t, err)
	if err := unix.Connect(fd, sockaddr(ip, port)); err != unix.EINPROGRESS {
		t.Fatalf("connect: %v", err)
	}
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	if n, err := unix.Poll(p, 5000); err != nil || n == 0 {
		t.Fatalf("handshake: %v %d", err, n)
	}
	if e, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR); err != nil || e != 0 {
		t.Fatalf("handshake: %v %d", err, e)
	}
	return fd
}

// entryOf is the map entry of a connection, by its number.
func entryOf(t *testing.T, tr *tracer.Tracer, conn uint64) (uint64, bpf.KtraceConn) {
	t.Helper()
	m := tr.Collection().Maps["npd_conns"]
	var key uint64
	var c bpf.KtraceConn
	it := m.Iterate()
	for it.Next(&key, &c) {
		if c.Id == conn {
			return key, c
		}
	}
	must(t, it.Err())
	t.Fatalf("connection %d has no entry", conn)
	return 0, bpf.KtraceConn{}
}

// eventsOf reads a tracer into a channel until it is detached.
func eventsOf(tr *tracer.Tracer) (chan ktrace.Event, func()) {
	events := make(chan ktrace.Event, 4096)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = tr.Read(func(e *ktrace.Event) error { events <- *e; return nil }, func() error { return nil })
	}()
	return events, func() { _ = tr.Detach(); <-done; close(events) }
}

// An entry that no longer describes the socket it was made for must not take
// over the events of the socket that reuses the memory: neither the end of the
// connection nor a packet that is dropped on its way out.
func TestStaleEntryIsRejected(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7701)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)
	defer stop()
	waitFor := func(want func(ktrace.Event) bool) ktrace.Event {
		t.Helper()
		for {
			select {
			case e, ok := <-events:
				if !ok {
					t.Fatal("the tracer ended")
				}
				if want(e) {
					return e
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the event did not arrive")
			}
		}
	}

	// A packet that is dropped on its way out is reported while the entry is
	// the one of this connection.
	fd := dial(t, serverIP, 7701)
	defer unix.Close(fd)
	open := waitFor(func(e ktrace.Event) bool { return e.Kind == ktrace.KindState && e.New == ktrace.StateSynSent })
	l.nftDrop(l.a, nftables.ChainHookOutput, 7701)
	_, err = unix.Write(fd, []byte("hello"))
	must(t, err)
	drop := waitFor(func(e ktrace.Event) bool { return e.Kind == ktrace.KindDrop })
	if drop.Conn != open.Conn || drop.Reason == "" {
		t.Fatalf("drop %+v, connection %d", drop, open.Conn)
	}

	// The same memory, described as another socket.
	key, c := entryOf(t, tr, open.Conn)
	c.Cookie = 0xdeadbeef
	must(t, tr.Collection().Maps["npd_conns"].Put(key, c))
	_, err = unix.Write(fd, []byte("hello again"))
	must(t, err)
	must(t, unix.Close(fd))
	deadline := time.After(1500 * time.Millisecond)
	for {
		select {
		case e, ok := <-events:
			if !ok {
				t.Fatal("the tracer ended")
			}
			if e.Conn != open.Conn {
				continue
			}
			if e.Kind == ktrace.KindDrop || (e.Kind == ktrace.KindState && e.New == ktrace.StateClose) {
				t.Fatalf("attributed to the stale entry: %+v", e)
			}
		case <-deadline:
			var still bpf.KtraceConn
			if err := tr.Collection().Maps["npd_conns"].Lookup(key, &still); err == nil {
				t.Error("the stale entry is still there")
			}
			return
		}
	}
}

// A process that gets the PID of another one is not the process that was
// checked, even when it belongs to the same user.
func TestPIDReuse(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7702)
	self, err := os.Executable()
	must(t, err)
	spawn := func() (*exec.Cmd, func()) {
		c := exec.Command(self)
		c.Dir = "/"
		c.Env = []string{"NPD_ROLE=connect", "NPD_CONNECT=" + serverIP + " 7702 3"}
		in, err := c.StdinPipe()
		must(t, err)
		must(t, c.Start())
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		return c, func() { _, _ = in.Write([]byte("x")) }
	}
	first, run := spawn()
	pid := first.Process.Pid
	h := start(t, "-mode", "watch", "-pids", strconv.Itoa(pid))
	if h.ready.ReasonCode != "" {
		t.Fatalf("%+v", h.ready)
	}
	run()
	time.Sleep(500 * time.Millisecond)
	must(t, first.Process.Kill())
	_ = first.Wait() // it reports the signal it was killed with

	// The next process gets the PID of the first one. Only a kernel built with
	// CONFIG_CHECKPOINT_RESTORE can be told which PID to hand out.
	if _, err := os.Stat("/proc/sys/kernel/ns_last_pid"); err != nil {
		t.Skipf("this kernel cannot force a PID: %v", err)
	}
	if err := os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(strconv.Itoa(pid-1)), 0o644); err != nil {
		t.Skipf("this kernel cannot force a PID: %v", err)
	}
	second, run2 := spawn()
	if second.Process.Pid != pid {
		t.Skipf("no PID reuse: %d and %d", pid, second.Process.Pid)
	}
	run2()
	time.Sleep(time.Second)
	ev, sum := h.finish(t)
	var opened int
	for _, e := range ev {
		if e.Kind == ktrace.KindState && e.New == ktrace.StateSynSent {
			opened++
		}
	}
	if opened != 3 {
		t.Errorf("%d connections were recorded, want the 3 of the first process (%+v)", opened, sum)
	}
}

// Two sockets that open towards each other at the same time both pass through
// SYN_RECV before they are established; such a connection stays followed.
func TestSimultaneousOpen(t *testing.T) {
	const portA, portB = 7901, 7902
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeWatch, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)

	fresh := func() []int {
		fds := make([]int, 2)
		for i, port := range []int{portA, portB} {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			must(t, err)
			must(t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
			must(t, unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}))
			fds[i] = fd
		}
		return fds
	}
	// A socket that failed reports its error once and is writable afterwards,
	// so "connected" is asked of the peer address, not of the error.
	up := func(fd int) bool {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		if n, err := unix.Poll(p, 0); err != nil || n != 1 {
			return false
		}
		_, err := unix.Getpeername(fd)
		return err == nil
	}
	// Both connect at once; the other side has to be in SYN_SENT when the SYN
	// arrives, which is a matter of timing on a fast machine.
	drain := func() {
		for {
			select {
			case <-events:
			default:
				return
			}
		}
	}
	var fds []int
	established := false
	for try := 0; try < 2000 && !established; try++ {
		drain() // what the last attempt produced
		fds = fresh()
		go_ := make(chan struct{})
		var wg sync.WaitGroup
		for i, fd := range fds {
			wg.Add(1)
			go func(fd, port int) {
				defer wg.Done()
				<-go_
				_ = unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
			}(fd, []int{portB, portA}[i])
		}
		close(go_)
		wg.Wait()
		for i := 0; i < 20 && !(up(fds[0]) && up(fds[1])); i++ {
			time.Sleep(5 * time.Millisecond)
		}
		if up(fds[0]) && up(fds[1]) {
			established = true
			break
		}
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, fd := range fds {
		defer unix.Close(fd)
	}
	stop()
	var conns, established2 int
	var log []string
	for e := range events {
		log = append(log, fmt.Sprintf("%s conn=%d %d->%d", e.Kind, e.Conn, e.Old, e.New))
		if e.Kind != ktrace.KindState {
			continue
		}
		if e.New == ktrace.StateSynSent {
			conns++
		}
		if e.New == ktrace.StateEstablished {
			established2++
		}
	}
	t.Logf("events: %v", log)
	if !established {
		t.Skipf("no simultaneous open in 2000 attempts on this machine (%d connections, %d established)", conns, established2)
	}
	if conns != 2 || established2 != 2 {
		t.Errorf("%d connections, %d established", conns, established2)
	}
}

// An IPv6 packet behind a destination options header and the first fragment
// of a TCP packet are read; a fragment that is not the first one is not, and
// is counted.
func TestIPv6Fragments(t *testing.T) {
	l := newLab(t)
	l.addr(l.a, "a1", clientIP6+"/64")
	l.addr(l.b, "b1", serverIP6+"/64")
	// Nothing waits for neighbour discovery.
	mac := func(ns netns.NsHandle, name string) (net.HardwareAddr, int) {
		var hw net.HardwareAddr
		var index int
		l.in(ns, func() {
			k, err := netlink.LinkByName(name)
			must(t, err)
			hw, index = k.Attrs().HardwareAddr, k.Attrs().Index
		})
		return hw, index
	}
	a1mac, a1 := mac(l.a, "a1")
	b1mac, b1 := mac(l.b, "b1")
	l.in(l.a, func() {
		must(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: a1, State: netlink.NUD_PERMANENT,
			Family: unix.AF_INET6, IP: net.ParseIP(serverIP6), HardwareAddr: b1mac}))
	})
	l.in(l.b, func() {
		must(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: b1, State: netlink.NUD_PERMANENT,
			Family: unix.AF_INET6, IP: net.ParseIP(clientIP6), HardwareAddr: a1mac}))
	})
	l.nftDrop6(l.b, nftables.ChainHookInput, 7703) // nothing answers
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)

	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(fd)
	if err := unix.Connect(fd, sockaddr(serverIP6, 7703)); err != unix.EINPROGRESS {
		t.Fatalf("connect: %v", err)
	}
	// The SYN of our connection: the state event has no source port yet.
	var syn ktrace.Event
	var kinds []string
	deadline := time.After(5 * time.Second)
	for syn.Kind == "" {
		select {
		case e := <-events:
			kinds = append(kinds, fmt.Sprintf("%s %d->%d", e.Kind, e.Old, e.New))
			if e.Kind == ktrace.KindTX && e.Flags&ktrace.FlagSYN != 0 {
				syn = e
			}
		case <-deadline:
			t.Fatalf("the SYN was not seen, got %v", kinds)
		}
	}
	_, sport, err := net.SplitHostPort(syn.Src)
	must(t, err)
	src, err := strconv.Atoi(sport)
	must(t, err)

	send := func(next byte, fragment bool, offset uint16, more bool) {
		p := make([]byte, 40+8+20)
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:], uint16(len(p)-40))
		p[6], p[7] = next, 64
		copy(p[8:24], net.ParseIP(serverIP6).To16())
		copy(p[24:40], net.ParseIP(clientIP6).To16())
		p[40] = 6 // what follows the extension header
		if fragment {
			p[41] = 0
			flags := offset << 3
			if more {
				flags |= 1
			}
			binary.BigEndian.PutUint16(p[42:], flags)
		}
		tcp := p[48:]
		binary.BigEndian.PutUint16(tcp[0:], 7703)
		binary.BigEndian.PutUint16(tcp[2:], uint16(src))
		tcp[12], tcp[13] = 5<<4, 0x12 // SYN|ACK
		var a [16]byte
		copy(a[:], net.ParseIP(clientIP6).To16())
		var sendErr error
		l.in(l.b, func() {
			var rfd int
			if rfd, sendErr = unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_RAW); sendErr != nil {
				return
			}
			defer unix.Close(rfd)
			sendErr = unix.Sendto(rfd, p, 0, &unix.SockaddrInet6{Addr: a})
		})
		must(t, sendErr)
	}
	count := func() (rx int) {
		for {
			select {
			case e := <-events:
				if e.Kind == ktrace.KindRX {
					rx++
				}
			case <-time.After(500 * time.Millisecond):
				return rx
			}
		}
	}

	send(60, false, 0, false) // destination options
	if n := count(); n != 1 {
		t.Errorf("behind destination options: %d answers, want 1", n)
	}
	send(44, true, 0, true) // the first fragment
	if n := count(); n != 1 {
		t.Errorf("first fragment: %d answers, want 1", n)
	}
	send(44, true, 8, false) // a fragment that is not the first one
	if n := count(); n != 0 {
		t.Errorf("later fragment: %d answers, want 0", n)
	}
	stop()
	lost, err := tr.Lost()
	must(t, err)
	unparsed, err := tr.Unparsed()
	must(t, err)
	if unparsed == 0 {
		t.Errorf("the fragment that could not be read was not counted (lost %d)", lost)
	}
}

// Two connections that claim the same addresses cannot be told apart by their
// answers. The index says so, it keeps saying so when a third connection
// claims them, and closing the connections in between does not clear it.
func TestAmbiguousAddresses(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7801)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)
	index := tr.Collection().Maps["npd_tuples"]

	// A first owner of these addresses that is not one of ours.
	tuple := bpf.KtraceTuple{Family: 4, Sport: 40000, Dport: 7801}
	copy(tuple.Saddr[:4], net.ParseIP(clientIP).To4())
	copy(tuple.Daddr[:4], net.ParseIP(serverIP).To4())
	must(t, index.Put(tuple, bpf.KtraceIndex{Id: 999}))
	ambiguous := func(what string) {
		t.Helper()
		var ix bpf.KtraceIndex
		must(t, index.Lookup(tuple, &ix))
		if ix.Id != 0 {
			t.Errorf("%s: the index names connection %d instead of staying ambiguous", what, ix.Id)
		}
	}

	open := func() int {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		must(t, err)
		must(t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
		must(t, unix.Bind(fd, &unix.SockaddrInet4{Port: 40000, Addr: [4]byte{198, 51, 100, 1}}))
		must(t, unix.Connect(fd, &unix.SockaddrInet4{Port: 7801, Addr: [4]byte{198, 51, 100, 2}}))
		return fd
	}
	// The second owner: the entry becomes "two connections claim this".
	fd := open()
	time.Sleep(300 * time.Millisecond)
	ambiguous("after the second owner")
	// The third owner, after the second one closed.
	unix.Close(fd)
	time.Sleep(100 * time.Millisecond)
	ambiguous("after the second owner closed")
	fd = open()
	time.Sleep(300 * time.Millisecond)
	ambiguous("after the third owner")
	unix.Close(fd)
	time.Sleep(300 * time.Millisecond)
	ambiguous("after everything closed")
	stop()

	var conns, rx int
	marked := map[uint64]bool{}
	for e := range events {
		switch e.Kind {
		case ktrace.KindState:
			if e.New == ktrace.StateSynSent {
				conns++
			}
		case ktrace.KindAmbiguous:
			marked[e.Conn] = true
		case ktrace.KindRX:
			rx++
		}
	}
	if conns != 2 {
		t.Fatalf("%d connections, want 2", conns)
	}
	// The first owner and both of ours, and nobody else.
	if len(marked) != 3 || !marked[999] {
		t.Errorf("%d connections were marked ambiguous: %v", len(marked), marked)
	}
	// No answer can be attributed once the addresses are claimed twice.
	if rx != 0 {
		t.Errorf("%d answers were attributed", rx)
	}
}
