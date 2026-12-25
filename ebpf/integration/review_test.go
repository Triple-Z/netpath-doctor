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

// tupleOf is the key of the address index for a connection that was opened
// with this event.
func tupleOf(e ktrace.Event) bpf.KtraceTuple {
	host, port := func(s string) (net.IP, uint16) {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return nil, 0
		}
		n, _ := strconv.Atoi(p)
		return net.ParseIP(h), uint16(n)
	}(e.Src)
	peer, peerPort := func(s string) (net.IP, uint16) {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return nil, 0
		}
		n, _ := strconv.Atoi(p)
		return net.ParseIP(h), uint16(n)
	}(e.Dst)
	t := bpf.KtraceTuple{Family: 4, Sport: port, Dport: peerPort}
	copy(t.Saddr[:4], host.To4())
	copy(t.Daddr[:4], peer.To4())
	return t
}

// sendTCP sends a TCP packet with the given flags from the second namespace to
// the first one.
func sendTCP(t *testing.T, l *lab, from, to string, flags byte, body int) {
	t.Helper()
	host, port, _ := net.SplitHostPort(from)
	peer, peerPort, _ := net.SplitHostPort(to)
	src, _ := strconv.Atoi(port)
	dst, _ := strconv.Atoi(peerPort)
	p := make([]byte, 20+20+body)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, 6
	copy(p[12:16], net.ParseIP(host).To4())
	copy(p[16:20], net.ParseIP(peer).To4())
	tcp := p[20:]
	binary.BigEndian.PutUint16(tcp[0:], uint16(src))
	binary.BigEndian.PutUint16(tcp[2:], uint16(dst))
	if len(tcp) >= 14 {
		tcp[12], tcp[13] = 5<<4, flags
	}
	var a [4]byte
	copy(a[:], net.ParseIP(peer).To4())
	var err error
	l.in(l.b, func() {
		var fd int
		if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW); err != nil {
			return
		}
		defer unix.Close(fd)
		err = unix.Sendto(fd, p, 0, &unix.SockaddrInet4{Addr: a})
	})
	must(t, err)
}

// An entry of the address index whose connection is gone, or whose socket is
// another one by now, attributes nothing: neither an answer nor a drop.
func TestStaleIndexAttributesNothing(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7802)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)
	conns := tr.Collection().Maps["npd_conns"]
	index := tr.Collection().Maps["npd_tuples"]
	drain := func() (rx, drops int) {
		for {
			select {
			case e := <-events:
				switch e.Kind {
				case ktrace.KindRX:
					rx++
				case ktrace.KindDrop:
					drops++
				}
			case <-time.After(400 * time.Millisecond):
				return rx, drops
			}
		}
	}
	open := func(port int) (int, ktrace.Event) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		must(t, err)
		must(t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
		must(t, unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{198, 51, 100, 1}}))
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 7802, Addr: [4]byte{198, 51, 100, 2}}); err != unix.EINPROGRESS {
			t.Fatalf("connect: %v", err)
		}
		var syn ktrace.Event
		deadline := time.After(5 * time.Second)
		for syn.Kind == "" {
			select {
			case e := <-events:
				if e.Kind == ktrace.KindTX && e.Flags&ktrace.FlagSYN != 0 {
					syn = e
				}
			case <-deadline:
				t.Fatal("the SYN was not seen")
			}
		}
		return fd, syn
	}

	// While the entry is the one of this connection, an answer and its drop
	// are both attributed.
	fd, syn := open(40001)
	drain()                                        // what the handshake itself produced
	l.nftDrop(l.a, nftables.ChainHookInput, 40001) // answers are dropped here
	sendTCP(t, l, syn.Dst, syn.Src, 0x04, 0)       // RST
	if rx, drops := drain(); rx != 1 || drops != 1 {
		t.Fatalf("valid entry: %d answers, %d drops, want 1 and 1", rx, drops)
	}

	// The socket memory now serves another connection.
	key, c := entryOf(t, tr, syn.Conn)
	c.Cookie = 0xdeadbeef
	must(t, conns.Put(key, c))
	sendTCP(t, l, syn.Dst, syn.Src, 0x04, 0)
	if rx, drops := drain(); rx != 0 || drops != 0 {
		t.Errorf("stale entry: %d answers, %d drops, want none", rx, drops)
	}
	var ix bpf.KtraceIndex
	if err := index.Lookup(tupleOf(syn), &ix); err == nil {
		t.Error("the index entry of a stale connection is still there")
	}
	unix.Close(fd)

	// The connection is gone from the table, the index entry stays. The first
	// address is in TIME_WAIT, so this one uses another.
	l.nftDrop(l.a, nftables.ChainHookInput, 40002)
	fd, syn = open(40002)
	drain()
	key, _ = entryOf(t, tr, syn.Conn)
	must(t, conns.Delete(key))
	sendTCP(t, l, syn.Dst, syn.Src, 0x04, 0)
	if rx, drops := drain(); rx != 0 || drops != 0 {
		t.Errorf("entry without a connection: %d answers, %d drops, want none", rx, drops)
	}
	if err := index.Lookup(tupleOf(syn), &ix); err == nil {
		t.Error("the index entry without a connection is still there")
	}
	unix.Close(fd)
	stop()
}

// A socket that is no longer a connection attributes nothing, although every
// one of its fields can still be read. Both tables can keep naming such a
// socket when the end of the connection was missed; a peer that resets a
// connection whose file is still open needs no lost event for that.
func TestClosedSocketAttributesNothing(t *testing.T) {
	l := newLab(t)
	srv := l.listener(l.b, serverIP, 7806)
	t.Cleanup(func() { unix.Close(srv) })
	peers := make(chan int, 4)
	go func() {
		for {
			c, _, err := unix.Accept(srv)
			if err != nil {
				return
			}
			peers <- c
		}
	}()
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)
	conns := tr.Collection().Maps["npd_conns"]
	index := tr.Collection().Maps["npd_tuples"]
	drain := func() (rx, drops int) {
		for {
			select {
			case e := <-events:
				switch e.Kind {
				case ktrace.KindRX:
					rx++
				case ktrace.KindDrop:
					drops++
				}
			case <-time.After(400 * time.Millisecond):
				return rx, drops
			}
		}
	}

	// A connection whose peer stays connected.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	must(t, err)
	must(t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
	must(t, unix.Bind(fd, &unix.SockaddrInet4{Port: 40006, Addr: [4]byte{198, 51, 100, 1}}))
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 7806, Addr: [4]byte{198, 51, 100, 2}}); err != unix.EINPROGRESS {
		t.Fatalf("connect: %v", err)
	}
	var syn ktrace.Event
	deadline := time.After(5 * time.Second)
	for syn.Kind == "" {
		select {
		case e := <-events:
			if e.Kind == ktrace.KindTX && e.Flags&ktrace.FlagSYN != 0 {
				syn = e
			}
		case <-deadline:
			t.Fatal("the SYN was not seen")
		}
	}
	if n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}, 5000); err != nil || n == 0 {
		t.Fatalf("handshake: %v %d", err, n)
	}
	if e, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR); err != nil || e != 0 {
		t.Fatalf("handshake: %v %d", err, e)
	}
	var peer int
	select {
	case peer = <-peers:
	case <-time.After(5 * time.Second):
		t.Fatal("the peer did not accept")
	}
	drain()

	// What both tables look like when the end of a connection was missed: the
	// entries are taken away and put back by hand. They are the same values in
	// every phase below, so the only thing that changes is the socket itself.
	key, c := entryOf(t, tr, syn.Conn)
	tuple := tupleOf(syn)
	var ix bpf.KtraceIndex
	must(t, index.Lookup(tuple, &ix))
	if ix.Id != syn.Conn {
		t.Fatalf("the index names connection %d, want %d", ix.Id, syn.Conn)
	}
	restore := func() {
		must(t, conns.Put(key, c))
		must(t, index.Put(tuple, ix))
	}

	// While the socket is a connection, the entries that were put back
	// attribute an answer.
	restore()
	sendTCP(t, l, syn.Dst, syn.Src, 0x04, 0) // RST
	if rx, _ := drain(); rx != 1 {
		t.Fatalf("open connection: %d answers, want 1", rx)
	}
	if _, err := unix.Write(fd, []byte("x")); err != nil {
		t.Fatalf("the connection is not open any more: %v", err)
	}

	// The connection ends: the peer resets it. The socket object stays with
	// its file, in state CLOSE, and keeps its cookie, its addresses and its
	// owner.
	must(t, unix.SetsockoptLinger(peer, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0}))
	must(t, unix.Close(peer))
	for end := time.Now().Add(5 * time.Second); ; {
		var c2 bpf.KtraceConn
		var ix2 bpf.KtraceIndex
		if conns.Lookup(key, &c2) != nil && index.Lookup(tuple, &ix2) != nil {
			break // the state hook saw the end and dropped both entries
		}
		if time.Now().After(end) {
			t.Fatal("the end of the connection was not seen")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := unix.Write(fd, []byte("x")); err == nil {
		t.Fatal("the connection is still open")
	}
	drain()

	// Both tables name the socket again, as if the end had been missed.
	restore()
	sendTCP(t, l, syn.Dst, syn.Src, 0x04, 0)
	if rx, drops := drain(); rx != 0 || drops != 0 {
		t.Errorf("closed connection: %d answers, %d drops, want none", rx, drops)
	}
	var still bpf.KtraceIndex
	if err := index.Lookup(tuple, &still); err == nil {
		t.Error("the index entry of a closed connection is still there")
	}

	// The same for a packet that only the dropping hook looks at.
	restore()
	l.nftDrop(l.a, nftables.ChainHookInput, 40006)
	sendTCP(t, l, syn.Dst, syn.Src, 0x10, 0) // ACK
	if rx, drops := drain(); rx != 0 || drops != 0 {
		t.Errorf("closed connection: %d answers, %d drops, want none", rx, drops)
	}

	// The file is closed as well: the socket is released. Whatever its memory
	// still holds, nothing is attributed to it.
	must(t, unix.Close(fd))
	time.Sleep(200 * time.Millisecond) // the state hook may see the end again
	drain()
	restore()
	sendTCP(t, l, syn.Dst, syn.Src, 0x10, 0)
	if rx, drops := drain(); rx != 0 || drops != 0 {
		t.Errorf("released connection: %d answers, %d drops, want none", rx, drops)
	}
	stop()
}

// A packet that is known to be TCP but whose header does not fit into the
// linear part is counted as unreadable, and nothing is attributed.
func TestShortPacket(t *testing.T) {
	l := newLab(t)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)
	before, err := tr.Unparsed()
	must(t, err)
	// 20 bytes of IPv4 that say TCP, and four bytes of what should be a TCP
	// header: 14 are needed.
	sendTCP(t, l, serverIP+":7803", clientIP+":40002", 0x12, -16)
	time.Sleep(300 * time.Millisecond)
	after, err := tr.Unparsed()
	must(t, err)
	if after <= before {
		t.Errorf("unreadable packets: %d before, %d after", before, after)
	}
	stop()
	for e := range events {
		if e.Kind == ktrace.KindRX || e.Kind == ktrace.KindDrop {
			t.Errorf("attributed: %+v", e)
		}
	}
}

// When the address index is full, the addresses of a connection cannot be
// registered: its answers must not be attributed, and the trace says so.
func TestFullIndexAttributesNothing(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7804)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	index := tr.Collection().Maps["npd_tuples"]
	filled := 0
	for i := 0; i < 2048; i++ { // the table holds 1024 entries
		k := bpf.KtraceTuple{Family: 4, Sport: uint16(20000 + i), Dport: 9}
		copy(k.Saddr[:4], net.ParseIP("203.0.113.7").To4())
		copy(k.Daddr[:4], net.ParseIP("203.0.113.8").To4())
		if err := index.Put(k, bpf.KtraceIndex{Id: 1, Sk: 0}); err != nil {
			break
		}
		filled++
	}
	t.Logf("the index holds %d entries", filled)
	events, stop := eventsOf(tr)
	fd := dial(t, serverIP, 7804)
	defer unix.Close(fd)
	// What comes before the SYN is kept: an address that cannot be registered
	// is reported with the packet that tried.
	var syn ktrace.Event
	var before []ktrace.Event
	deadline := time.After(5 * time.Second)
	for syn.Kind == "" {
		select {
		case e := <-events:
			if e.Kind == ktrace.KindTX && e.Flags&ktrace.FlagSYN != 0 {
				syn = e
				break
			}
			before = append(before, e)
		case <-deadline:
			t.Fatal("the SYN was not seen")
		}
	}
	var ix bpf.KtraceIndex
	if err := index.Lookup(tupleOf(syn), &ix); err == nil {
		t.Errorf("the addresses were registered although the index is full: %+v", ix)
	}
	sendTCP(t, l, syn.Dst, syn.Src, 0x12, 0) // SYN-ACK
	rx, ambiguous := 0, 0
	for _, e := range before {
		if e.Kind == ktrace.KindAmbiguous {
			ambiguous++
		}
	}
	deadline = time.After(500 * time.Millisecond)
	for {
		select {
		case e := <-events:
			switch e.Kind {
			case ktrace.KindRX:
				rx++
			case ktrace.KindAmbiguous:
				ambiguous++
			}
		case <-deadline:
			stop()
			if rx != 0 {
				t.Errorf("%d answers were attributed although the addresses are not registered", rx)
			}
			if ambiguous == 0 {
				t.Error("the connection was not marked")
			}
			if lost, err := tr.Lost(); err != nil || lost == 0 {
				t.Errorf("lost events: %d (%v)", lost, err)
			}
			return
		}
	}
}

// Addresses that two connections claimed stay that way. The record of such
// addresses is only written, never removed, so a connection that registers
// them afterwards gets nothing attributed, whatever happened to the entry of
// the index.
func TestAmbiguousRecordHolds(t *testing.T) {
	l := newLab(t)
	srv := l.listener(l.b, serverIP, 7807) // nobody accepts: no second connection
	defer unix.Close(srv)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)
	record := tr.Collection().Maps["npd_ambiguous"]
	index := tr.Collection().Maps["npd_tuples"]

	// The addresses are recorded as claimed twice before the connection that
	// uses them is opened.
	tuple := bpf.KtraceTuple{Family: 4, Sport: 40007, Dport: 7807}
	copy(tuple.Saddr[:4], net.ParseIP(clientIP).To4())
	copy(tuple.Daddr[:4], net.ParseIP(serverIP).To4())
	must(t, record.Put(tuple, uint64(1)))

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(fd)
	must(t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
	must(t, unix.Bind(fd, &unix.SockaddrInet4{Port: 40007, Addr: [4]byte{198, 51, 100, 1}}))
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 7807, Addr: [4]byte{198, 51, 100, 2}}); err != unix.EINPROGRESS {
		t.Fatalf("connect: %v", err)
	}
	var syn ktrace.Event
	told := 0
	deadline := time.After(5 * time.Second)
	for syn.Kind == "" {
		select {
		case e := <-events:
			if e.Kind == ktrace.KindAmbiguous {
				told++
			}
			if e.Kind == ktrace.KindTX && e.Flags&ktrace.FlagSYN != 0 {
				syn = e
			}
		case <-deadline:
			t.Fatal("the SYN was not seen")
		}
	}
	if syn.Src != clientIP+":40007" || syn.Dst != serverIP+":7807" {
		t.Fatalf("the connection uses %s -> %s", syn.Src, syn.Dst)
	}
	var ix bpf.KtraceIndex
	if err := index.Lookup(tuple, &ix); err == nil {
		t.Errorf("the entry of the index names connection %d", ix.Id)
	}

	// An answer that arrives for these addresses is not attributed: the
	// address index has no entry for them. A packet that carries the socket of
	// the connection is another matter: that one is attributed by identity.
	sendTCP(t, l, syn.Dst, syn.Src, 0x12, 0) // SYN-ACK
	rx := 0
	for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); {
		select {
		case e := <-events:
			switch e.Kind {
			case ktrace.KindRX:
				rx++
			case ktrace.KindAmbiguous:
				told++
			}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if rx != 0 {
		t.Errorf("recorded addresses: %d answers, want none", rx)
	}
	if told == 0 {
		t.Error("the connection was not marked")
	}

	// The record is still there when the connection ends.
	must(t, unix.Close(fd))
	time.Sleep(200 * time.Millisecond)
	var still uint64
	if err := record.Lookup(tuple, &still); err != nil {
		t.Errorf("the record of the addresses is gone: %v", err)
	}
	stop()
}
