// Package t0 is the integration test of the T0 experiment. It needs root on a
// disposable machine and only runs when T0=1.
package t0

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/ebpf/tracer"
)

func TestMain(m *testing.M) {
	if os.Getenv("T0_PARENT") == "1" { // holds the helper's stdin until killed
		c := exec.Command(helperPath())
		_, _ = c.StdinPipe()
		c.Stdout = os.Stdout
		_ = c.Run()
		return
	}
	if os.Getenv("T0") != "1" {
		fmt.Println("T0 is not set: skipping")
		return
	}
	var u unix.Utsname
	_ = unix.Uname(&u)
	b, _ := os.ReadFile("../bpf/ktrace_bpfel.o")
	fmt.Printf("T0-ENV kernel=%s arch=%s object_sha256=%x\n", unix.ByteSliceToString(u.Release[:]), runtime.GOARCH, sha256.Sum256(b))
	os.Exit(m.Run())
}

func helperPath() string {
	p := os.Getenv("T0_HELPER")
	if p == "" {
		p = "../bin/t0trace-" + runtime.GOARCH
	}
	p, _ = filepath.Abs(p)
	return p
}

type line struct {
	Type, Error, Kind, Comm, Reason, Src, Dst string
	Sock, Events, Lost                        uint64
	TGID, IfIndex, NetNS                      uint32
	Flags, Old, New                           uint8
}

type helper struct {
	t     *testing.T
	cmd   *exec.Cmd
	stdin io.Closer
	sc    *bufio.Scanner
}

func start(t *testing.T, args ...string) (*helper, error) {
	t.Helper()
	return launch(t, exec.Command(helperPath(), args...))
}

func launch(t *testing.T, cmd *exec.Cmd) (*helper, error) {
	t.Helper()
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &helper{t, cmd, in, bufio.NewScanner(out)}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	l := h.next()
	if l.Type != "ready" {
		return nil, errors.New(l.Error)
	}
	return h, nil
}

func (h *helper) next() (l line) {
	if h.sc.Scan() {
		if err := json.Unmarshal(h.sc.Bytes(), &l); err != nil {
			h.t.Fatalf("%q: %v", h.sc.Text(), err)
		}
	}
	return
}

// finish closes stdin and returns every event plus the summary.
func (h *helper) finish() (events []line, sum line) {
	h.t.Helper()
	h.stdin.Close()
	for {
		l := h.next()
		switch l.Type {
		case "event":
			events = append(events, l)
		case "summary":
			return events, l
		default:
			h.t.Fatalf("helper ended early: %+v", l)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const (
	clientIP  = "198.51.100.1"
	serverIP  = "198.51.100.2"
	remoteIP  = "203.0.113.9"
	clientIP6 = "2001:db8::1"
	serverIP6 = "2001:db8::2"
)

type lab struct {
	t       *testing.T
	a, b    netns.NsHandle
	inode   uint32 // of a
	ifindex uint32 // client side veth in a
}

// newLab joins two fresh namespaces with a veth pair. The calling goroutine
// stays locked to its thread, which ends up in namespace a.
func newLab(t *testing.T) *lab {
	t.Helper()
	runtime.LockOSThread() // never unlocked: the thread dies with the test
	l := &lab{t: t}
	var err error
	l.b, err = netns.New()
	must(t, err)
	l.a, err = netns.New()
	must(t, err)
	t.Cleanup(func() { l.a.Close(); l.b.Close() })
	var st unix.Stat_t
	must(t, unix.Fstat(int(l.a), &st))
	l.inode = uint32(st.Ino)
	l.ifindex = l.veth("a1", "b1", clientIP, serverIP)
	return l
}

func (l *lab) in(ns netns.NsHandle, f func()) {
	l.t.Helper()
	must(l.t, netns.Set(ns))
	f()
	must(l.t, netns.Set(l.a))
}

func (l *lab) veth(a, b, ipA, ipB string) uint32 {
	l.t.Helper()
	la := netlink.NewLinkAttrs()
	la.Name = a
	must(l.t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: b, PeerNamespace: netlink.NsFd(l.b)}))
	up := func(name, ip string) uint32 {
		k, err := netlink.LinkByName(name)
		must(l.t, err)
		must(l.t, netlink.LinkSetUp(k))
		if ip != "" {
			ad, err := netlink.ParseAddr(ip + "/24")
			must(l.t, err)
			must(l.t, netlink.AddrAdd(k, ad))
		}
		return uint32(k.Attrs().Index)
	}
	l.in(l.b, func() { up(b, ipB) })
	return up(a, ipA)
}

func (l *lab) addr(ns netns.NsHandle, link, cidr string) {
	l.t.Helper()
	l.in(ns, func() {
		k, err := netlink.LinkByName(link)
		must(l.t, err)
		ad, err := netlink.ParseAddr(cidr)
		must(l.t, err)
		if ad.IP.To4() == nil {
			ad.Flags = unix.IFA_F_NODAD // usable at once
		}
		must(l.t, netlink.AddrAdd(k, ad))
	})
}

func sysctl(t *testing.T, key, val string) {
	t.Helper()
	must(t, os.WriteFile("/proc/sys/net/ipv4/"+key, []byte(val), 0o644))
}

func ipDomain(ip string) int {
	if netip.MustParseAddr(ip).Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func sockaddr(ip string, port int) unix.Sockaddr {
	a := netip.MustParseAddr(ip)
	if a.Is4() {
		return &unix.SockaddrInet4{Port: port, Addr: a.As4()}
	}
	return &unix.SockaddrInet6{Port: port, Addr: a.As16()}
}

func (l *lab) listen(ip string, port int) {
	l.t.Helper()
	l.in(l.b, func() {
		fd, err := unix.Socket(ipDomain(ip), unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		must(l.t, err)
		must(l.t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
		must(l.t, unix.Bind(fd, sockaddr(ip, port)))
		must(l.t, unix.Listen(fd, 1024))
		l.t.Cleanup(func() { unix.Close(fd) })
		go func() {
			for {
				c, _, err := unix.Accept(fd)
				if err != nil {
					return
				}
				unix.Close(c)
			}
		}()
	})
}

// connect runs on the locked thread so that the socket belongs to namespace a.
func connect(ip string, port int, timeout time.Duration) error {
	fd, err := unix.Socket(ipDomain(ip), unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Connect(fd, sockaddr(ip, port)); err != unix.EINPROGRESS {
		return err
	}
	deadline := time.Now().Add(timeout)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return unix.ETIMEDOUT
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, err := unix.Poll(p, int(left.Milliseconds())+1)
		if err == unix.EINTR || (err == nil && n == 0) {
			continue
		}
		if err != nil {
			return err
		}
		e, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if err != nil {
			return err
		}
		if e != 0 {
			return syscall.Errno(e)
		}
		return nil
	}
}

// nftDrop drops TCP packets to port at the given hook of ns.
func (l *lab) nftDrop(ns netns.NsHandle, hook *nftables.ChainHook, port uint16) {
	l.t.Helper()
	c, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	must(l.t, err)
	tb := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "t0"})
	ch := c.AddChain(&nftables.Chain{Name: "c", Table: tb, Type: nftables.ChainTypeFilter, Hooknum: hook, Priority: nftables.ChainPriorityFilter})
	c.AddRule(&nftables.Rule{Table: tb, Chain: ch, Exprs: []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, port)},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}})
	must(l.t, c.Flush())
}

func count(ev []line, f func(line) bool) (n int) {
	for _, e := range ev {
		if f(e) {
			n++
		}
	}
	return
}

func isSYN(e line) bool    { return e.Flags&0x12 == 0x02 }
func isSYNACK(e line) bool { return e.Flags&0x12 == 0x12 }

func dump(t *testing.T, ev []line, sum line) {
	for _, e := range ev {
		t.Logf("%-5s old=%d new=%d flags=%#x reason=%s if=%d self=%v %s > %s", e.Kind, e.Old, e.New, e.Flags, e.Reason, e.IfIndex, int(e.TGID) == os.Getpid(), e.Src, e.Dst)
	}
	t.Logf("events=%d lost=%d", sum.Events, sum.Lost)
}

func (l *lab) trace(port int, extra ...string) *helper {
	l.t.Helper()
	h, err := start(l.t, append([]string{"-netns", fmt.Sprint(l.inode), "-port", fmt.Sprint(port)}, extra...)...)
	must(l.t, err)
	return h
}

func TestAttach(t *testing.T) {
	for _, hook := range tracer.AllHooks {
		t.Run(hook, func(t *testing.T) {
			h, err := start(t, "-hooks", hook)
			must(t, err)
			h.finish()
		})
	}
}

func TestSYN(t *testing.T) {
	for _, wake := range []string{"0", "65536"} {
		t.Run("wake="+wake, func(t *testing.T) {
			l := newLab(t)
			l.listen(serverIP, 8080)
			h := l.trace(8080, "-wake-bytes", wake)
			must(t, connect(serverIP, 8080, 5*time.Second))
			time.Sleep(200 * time.Millisecond)
			ev, sum := h.finish()
			dump(t, ev, sum)
			if n := count(ev, func(e line) bool {
				return e.Kind == "state" && e.Old == 7 && e.New == 2 && int(e.TGID) == os.Getpid()
			}); n != 1 {
				t.Errorf("CLOSE->SYN_SENT by this process: %d", n)
			}
			if n := count(ev, func(e line) bool { return e.Kind == "state" && e.Old == 2 && e.New == 1 }); n != 1 {
				t.Errorf("SYN_SENT->ESTABLISHED: %d", n)
			}
			if n := count(ev, func(e line) bool { return e.Kind == "tx" && isSYN(e) && e.IfIndex == l.ifindex }); n != 1 {
				t.Errorf("SYN on the client interface: %d", n)
			}
			if n := count(ev, func(e line) bool { return e.Kind == "rx" && isSYNACK(e) && e.IfIndex == l.ifindex }); n != 1 {
				t.Errorf("SYN-ACK on the client interface: %d", n)
			}
			if n := count(ev, func(e line) bool { return e.Kind == "drop" }); n != 0 || sum.Lost != 0 {
				t.Errorf("drops=%d lost=%d", n, sum.Lost)
			}
		})
	}
}

func TestSYN6(t *testing.T) {
	l := newLab(t)
	l.addr(l.a, "a1", clientIP6+"/64")
	l.addr(l.b, "b1", serverIP6+"/64")
	l.listen(serverIP6, 8086)
	h := l.trace(8086, "-wake-bytes", "0")
	must(t, connect(serverIP6, 8086, 5*time.Second))
	time.Sleep(200 * time.Millisecond)
	ev, sum := h.finish()
	dump(t, ev, sum)
	client := "[" + clientIP6 + "]:"
	server := "[" + serverIP6 + "]:8086"
	if n := count(ev, func(e line) bool {
		return e.Kind == "state" && e.Old == 7 && e.New == 2 && int(e.TGID) == os.Getpid() &&
			strings.HasPrefix(e.Src, client) && strings.HasSuffix(e.Dst, server)
	}); n != 1 {
		t.Errorf("CLOSE->SYN_SENT by this process: %d", n)
	}
	if n := count(ev, func(e line) bool {
		return e.Kind == "state" && e.Old == 2 && e.New == 1 &&
			strings.HasPrefix(e.Src, client) && strings.HasSuffix(e.Dst, server)
	}); n != 1 {
		t.Errorf("SYN_SENT->ESTABLISHED: %d", n)
	}
	if n := count(ev, func(e line) bool {
		return e.Kind == "tx" && isSYN(e) && strings.HasPrefix(e.Src, client) &&
			strings.HasSuffix(e.Dst, server) && e.IfIndex == l.ifindex
	}); n != 1 {
		t.Errorf("SYN on the client interface: %d", n)
	}
	if n := count(ev, func(e line) bool {
		return e.Kind == "rx" && isSYNACK(e) && strings.HasPrefix(e.Dst, client) &&
			strings.HasSuffix(e.Src, server)
	}); n != 1 {
		t.Errorf("SYN-ACK on the client interface: %d", n)
	}
	if n := count(ev, func(e line) bool { return e.Kind == "drop" }); n != 0 || sum.Lost != 0 {
		t.Errorf("drops=%d lost=%d", n, sum.Lost)
	}
}

func TestLocalNftDrop(t *testing.T) {
	l := newLab(t)
	l.listen(serverIP, 8081)
	l.nftDrop(l.a, nftables.ChainHookOutput, 8081)
	h := l.trace(8081)
	if err := connect(serverIP, 8081, 500*time.Millisecond); err != unix.ETIMEDOUT {
		t.Errorf("connect: %v", err)
	}
	ev, sum := h.finish()
	dump(t, ev, sum)
	if n := count(ev, func(e line) bool { return e.Kind == "drop" && isSYN(e) && e.Reason == "NETFILTER_DROP" }); n != 1 {
		t.Errorf("NETFILTER_DROP for the SYN: %d", n)
	}
	if n := count(ev, func(e line) bool { return e.Kind == "tx" }); n != 0 {
		t.Errorf("%d packets left although dropped", n)
	}
	if sum.Lost != 0 {
		t.Errorf("lost=%d", sum.Lost)
	}
}

// A drop on the far side must not look like a local one.
func TestRemoteDrop(t *testing.T) {
	l := newLab(t)
	l.nftDrop(l.b, nftables.ChainHookInput, 8082)
	h := l.trace(8082)
	if err := connect(serverIP, 8082, 1500*time.Millisecond); err != unix.ETIMEDOUT {
		t.Errorf("connect: %v", err)
	}
	ev, sum := h.finish()
	dump(t, ev, sum)
	if n := count(ev, func(e line) bool { return e.Kind == "tx" && isSYN(e) }); n < 1 {
		t.Error("the SYN was not seen leaving")
	}
	if n := count(ev, func(e line) bool { return e.Kind == "drop" || e.Kind == "rx" }); n != 0 {
		t.Errorf("%d drops or replies wrongly attributed", n)
	}
}

// The SYN leaves through a1 and the SYN-ACK comes back through a2.
func TestReversePathFilter(t *testing.T) {
	l := newLab(t)
	a2 := l.veth("a2", "b2", "", "")
	mac := func(name string) (hw net.HardwareAddr, idx int) {
		k, err := netlink.LinkByName(name)
		must(t, err)
		return k.Attrs().HardwareAddr, k.Attrs().Index
	}
	a2mac, _ := mac("a2")
	l.in(l.b, func() {
		for _, k := range []string{"all", "b1", "b2"} {
			sysctl(t, "conf/"+k+"/rp_filter", "0")
		}
		lo, err := netlink.LinkByName("lo")
		must(t, err)
		must(t, netlink.LinkSetUp(lo))
		ad, _ := netlink.ParseAddr(remoteIP + "/32")
		must(t, netlink.AddrAdd(lo, ad))
		_, idx := mac("b2")
		_, dst, _ := net.ParseCIDR(clientIP + "/32")
		must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: idx, Dst: dst, Scope: netlink.SCOPE_LINK}))
		must(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: idx, State: netlink.NUD_PERMANENT, IP: net.ParseIP(clientIP), HardwareAddr: a2mac}))
	})
	for _, k := range []string{"all", "a1", "a2"} {
		sysctl(t, "conf/"+k+"/rp_filter", "1")
	}
	_, dst, _ := net.ParseCIDR(remoteIP + "/32")
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: int(l.ifindex), Dst: dst, Gw: net.ParseIP(serverIP)}))
	// b answers ARP for a1 through b2 otherwise.
	a1mac, _ := mac("a1")
	l.in(l.b, func() {
		_, idx := mac("b1")
		must(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: idx, State: netlink.NUD_PERMANENT, IP: net.ParseIP(clientIP), HardwareAddr: a1mac}))
	})
	var b1mac net.HardwareAddr
	l.in(l.b, func() { b1mac, _ = mac("b1") })
	must(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: int(l.ifindex), State: netlink.NUD_PERMANENT, IP: net.ParseIP(serverIP), HardwareAddr: b1mac}))
	l.listen(remoteIP, 8083)
	h := l.trace(8083)
	if err := connect(remoteIP, 8083, 1500*time.Millisecond); err != unix.ETIMEDOUT {
		t.Errorf("connect: %v", err)
	}
	ev, sum := h.finish()
	dump(t, ev, sum)
	if n := count(ev, func(e line) bool {
		return e.Kind == "drop" && isSYNACK(e) && e.Reason == "IP_RPFILTER" && e.IfIndex == a2
	}); n < 1 {
		t.Error("no IP_RPFILTER drop of the SYN-ACK on a2")
	}
}

func TestShortConnections(t *testing.T) {
	l := newLab(t)
	l.listen(serverIP, 8084)
	h := l.trace(8084, "-hooks", "inet_sock_set_state")
	const want = 200
	for i := 0; i < want; i++ {
		must(t, connect(serverIP, 8084, 5*time.Second))
	}
	ev, sum := h.finish()
	socks, zero := map[uint64]bool{}, 0
	got := count(ev, func(e line) bool {
		ok := e.Kind == "state" && e.Old == 7 && e.New == 2 && int(e.TGID) == os.Getpid()
		if ok {
			socks[e.Sock] = true
			if strings.HasSuffix(e.Src, ":0") {
				zero++
			}
		}
		return ok
	})
	t.Logf("attributed %d/%d, distinct socket pointers=%d, source port still 0=%d, lost=%d", got, want, len(socks), zero, sum.Lost)
	if got != want || sum.Lost != 0 {
		t.Error("short connections were missed")
	}
}

func TestLossIsReported(t *testing.T) {
	l := newLab(t)
	l.listen(serverIP, 8085)
	h := l.trace(8085, "-hooks", "inet_sock_set_state", "-ring", fmt.Sprint(os.Getpagesize()), "-no-read")
	for i := 0; i < 300; i++ {
		must(t, connect(serverIP, 8085, 5*time.Second))
	}
	_, sum := h.finish()
	t.Logf("lost=%d", sum.Lost)
	if sum.Lost == 0 {
		t.Error("overflow went unreported")
	}
}

// A refused connection shows the RST and the interface it came from.
func TestRefused(t *testing.T) {
	l := newLab(t)
	h := l.trace(8087)
	if err := connect(serverIP, 8087, 5*time.Second); err != unix.ECONNREFUSED {
		t.Errorf("connect: %v", err)
	}
	ev, sum := h.finish()
	dump(t, ev, sum)
	if n := count(ev, func(e line) bool { return e.Kind == "rx" && e.Flags&0x04 != 0 && e.IfIndex == l.ifindex }); n != 1 {
		t.Errorf("RST on the client interface: %d", n)
	}
	if n := count(ev, func(e line) bool { return e.Kind == "drop" }); n != 0 || sum.Lost != 0 {
		t.Errorf("drops=%d lost=%d", n, sum.Lost)
	}
}

// answerSYN replies to every IPv4 SYN read from the TUN device, as a local
// proxy does.
func answerSYN(fd int, done chan struct{}) {
	sum := func(b []byte, s uint32) uint16 {
		for i := 0; i+1 < len(b); i += 2 {
			s += uint32(b[i])<<8 | uint32(b[i+1])
		}
		for s>>16 != 0 {
			s = s&0xffff + s>>16
		}
		return ^uint16(s)
	}
	buf := make([]byte, 2048)
	for {
		select {
		case <-done:
			return
		default:
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if n, _ := unix.Poll(p, 50); n <= 0 {
			continue
		}
		n, err := unix.Read(fd, buf)
		if err != nil || n < 40 || buf[0] != 0x45 || buf[9] != 6 || buf[33]&0x12 != 0x02 {
			continue
		}
		r := make([]byte, 40)
		r[0], r[3], r[8], r[9] = 0x45, 40, 64, 6
		copy(r[12:16], buf[16:20])
		copy(r[16:20], buf[12:16])
		binary.BigEndian.PutUint16(r[10:], sum(r[:20], 0))
		copy(r[20:22], buf[22:24])
		copy(r[22:24], buf[20:22])
		binary.BigEndian.PutUint32(r[24:], 1)
		binary.BigEndian.PutUint32(r[28:], binary.BigEndian.Uint32(buf[24:])+1)
		r[32], r[33], r[34] = 0x50, 0x12, 0xff
		// Pseudo header: addresses, protocol 6, TCP length 20.
		binary.BigEndian.PutUint16(r[36:], sum(r[12:], 6+20))
		_, _ = unix.Write(fd, r)
	}
}

// The handshake is completed by a program behind a TUN device: both the SYN
// and the SYN-ACK must be seen on that device.
func TestTUN(t *testing.T) {
	l := newLab(t)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	must(t, err)
	ifr, err := unix.NewIfreq("tun0")
	must(t, err)
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	must(t, unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr))
	k, err := netlink.LinkByName("tun0")
	must(t, err)
	must(t, netlink.LinkSetUp(k))
	l.addr(l.a, "tun0", "192.0.2.1/24")
	idx := uint32(k.Attrs().Index)
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() { answerSYN(fd, done); close(stopped) }()
	t.Cleanup(func() { close(done); <-stopped; unix.Close(fd) })
	h := l.trace(8088)
	must(t, connect("192.0.2.9", 8088, 5*time.Second))
	ev, sum := h.finish()
	dump(t, ev, sum)
	if n := count(ev, func(e line) bool { return e.Kind == "tx" && isSYN(e) && e.IfIndex == idx }); n != 1 {
		t.Errorf("SYN handed to tun0: %d", n)
	}
	if n := count(ev, func(e line) bool { return e.Kind == "rx" && isSYNACK(e) && e.IfIndex == idx }); n != 1 {
		t.Errorf("SYN-ACK injected through tun0: %d", n)
	}
}

// A user without root needs CAP_BPF and CAP_PERFMON, and nothing else.
func TestCapabilities(t *testing.T) {
	dir, err := os.MkdirTemp("", "t0caps")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	must(t, os.Chmod(dir, 0o755))
	b, err := os.ReadFile(helperPath())
	must(t, err)
	bin := filepath.Join(dir, "t0trace")
	must(t, os.WriteFile(bin, b, 0o755))
	for _, c := range []struct {
		name string
		caps []uintptr
		ok   bool
	}{
		{"bpf+perfmon", []uintptr{unix.CAP_BPF, unix.CAP_PERFMON}, true},
		{"bpf", []uintptr{unix.CAP_BPF}, false},
		{"none", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(bin)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Credential:  &syscall.Credential{Uid: 65534, Gid: 65534},
				AmbientCaps: c.caps,
			}
			h, err := launch(t, cmd)
			if (err == nil) != c.ok {
				t.Fatalf("loaded=%v, want %v: %v", err == nil, c.ok, err)
			}
			if err != nil {
				t.Log(err)
				return
			}
			h.finish()
		})
	}
}

func TestNonGPLIsRejected(t *testing.T) {
	for _, hook := range tracer.AllHooks {
		t.Run(hook, func(t *testing.T) {
			_, err := start(t, "-license", "Proprietary", "-hooks", hook)
			if err == nil {
				t.Fatal("loaded without a GPL-compatible license")
			}
			if !strings.Contains(err.Error(), "GPL") {
				t.Errorf("rejected for another reason: %v", err)
			}
			t.Log(err)
		})
	}
}

// residue lists loaded programs and maps of this experiment.
func residue(t *testing.T) (names []string) {
	t.Helper()
	for id := ebpf.ProgramID(0); ; {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		must(t, err)
		id = next
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		if i, err := p.Info(); err == nil && strings.HasPrefix(i.Name, "npd_") {
			names = append(names, "prog:"+i.Name)
		}
		p.Close()
	}
	for id := ebpf.MapID(0); ; {
		next, err := ebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		must(t, err)
		id = next
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			continue
		}
		if i, err := m.Info(); err == nil && strings.HasPrefix(i.Name, "npd_") {
			names = append(names, "map:"+i.Name)
		}
		m.Close()
	}
	return
}

func TestCleanup(t *testing.T) {
	check := func(t *testing.T, stop func()) {
		t.Helper()
		if n := residue(t); len(n) != 6 {
			t.Fatalf("want 4 programs and 2 maps while running, got %v", n)
		}
		begin := time.Now()
		stop()
		for time.Since(begin) < 10*time.Second {
			if len(residue(t)) == 0 {
				t.Logf("gone after %v", time.Since(begin).Round(time.Millisecond))
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Errorf("left behind: %v", residue(t))
	}
	if n := residue(t); len(n) != 0 {
		t.Fatalf("dirty start: %v", n)
	}
	t.Run("stdin-eof", func(t *testing.T) {
		h, err := start(t)
		must(t, err)
		check(t, func() { h.stdin.Close() })
	})
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGKILL} {
		t.Run(sig.String(), func(t *testing.T) {
			h, err := start(t)
			must(t, err)
			check(t, func() { must(t, h.cmd.Process.Signal(sig)) })
		})
	}
	t.Run("parent-killed", func(t *testing.T) {
		self, err := os.Executable()
		must(t, err)
		c := exec.Command(self)
		c.Env = append(os.Environ(), "T0_PARENT=1")
		out, err := c.StdoutPipe()
		must(t, err)
		must(t, c.Start())
		sc := bufio.NewScanner(out)
		if !sc.Scan() || !strings.Contains(sc.Text(), "ready") {
			t.Fatalf("helper: %q", sc.Text())
		}
		check(t, func() { must(t, c.Process.Kill()) })
		_ = c.Wait()
	})
}
