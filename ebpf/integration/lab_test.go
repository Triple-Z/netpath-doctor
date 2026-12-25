//go:build linux

// Package integration runs the real netpath-doctor with the real helper
// against scenarios built in throwaway network namespaces. It needs root on a
// disposable machine and only runs when NPD_INTEGRATION=1.
package integration

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// binDir holds root-owned copies of both programs, as an installation would.
var binDir string

func TestMain(m *testing.M) {
	if os.Getenv("NPD_ROLE") == "connect" {
		connectRole()
		return
	}
	if os.Getenv("NPD_INTEGRATION") != "1" {
		fmt.Println("NPD_INTEGRATION is not set: skipping")
		return
	}
	var u unix.Utsname
	_ = unix.Uname(&u)
	fmt.Printf("kernel=%s arch=%s\n", unix.ByteSliceToString(u.Release[:]), runtime.GOARCH)
	os.Exit(func() int {
		var err error
		if binDir, err = os.MkdirTemp("", "npd"); err != nil {
			panic(err)
		}
		defer os.RemoveAll(binDir)
		if err := os.Chmod(binDir, 0o755); err != nil {
			panic(err)
		}
		for _, name := range []string{"netpath-doctor", "netpath-doctor-ebpf"} {
			b, err := os.ReadFile("../bin/" + name + "-" + runtime.GOARCH)
			if err != nil {
				panic(err)
			}
			if err := os.WriteFile(filepath.Join(binDir, name), b, 0o755); err != nil {
				panic(err)
			}
		}
		return m.Run()
	}())
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// doctor builds a netpath-doctor command that runs in the namespace of the
// calling thread.
func doctor(args ...string) *exec.Cmd {
	c := exec.Command(filepath.Join(binDir, "netpath-doctor"),
		append([]string{"--json", "--lang", "en", "--no-doh", "--no-udp"}, args...)...)
	c.Env = []string{"PATH=" + os.Getenv("PATH")}
	return c
}

func report(t *testing.T, c *exec.Cmd) *model.Report {
	t.Helper()
	var errb bytes.Buffer
	c.Stderr = &errb
	out, err := c.Output()
	if err != nil {
		t.Fatalf("%v: %v\n%s", c.Args, err, errb.String())
	}
	r := &model.Report{}
	must(t, json.Unmarshal(out, r))
	b, _ := json.Marshal(r.KernelTrace)
	t.Logf("kernel_trace=%s", clip(string(b), 1500))
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Code, "KTRACE") || strings.HasPrefix(f.Code, "TCP") || strings.HasPrefix(f.Code, "PROC") {
			t.Logf("%s %s: %s", f.Severity, f.Code, f.Detail)
		}
	}
	return r
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// probe runs the target mode with --ebpf and expects a complete trace. An
// emulated machine is slow enough to lose an event now and then, which is
// reported; the scenario is then repeated.
func probe(t *testing.T, addr string, args ...string) *model.Report {
	t.Helper()
	for try := 1; ; try++ {
		r := report(t, doctor(append([]string{"--ebpf", "--no-http", "--timeout", "1500ms"}, append(args, addr)...)...))
		if r.KernelTrace == nil || r.KernelTrace.Status != "ok" {
			t.Fatalf("trace: %+v", r.KernelTrace)
		}
		if r.KernelTrace.LostEvents == 0 {
			return r
		}
		t.Logf("lost %d events", r.KernelTrace.LostEvents)
		if finding(r, "KTRACE_SYN_NO_REPLY") != nil {
			t.Fatal("a conclusion from absence in spite of a loss")
		}
		if try == 5 {
			t.Fatal("no complete trace")
		}
	}
}

func finding(r *model.Report, code string) *model.Finding {
	for i := range r.Findings {
		if r.Findings[i].Code == code {
			return &r.Findings[i]
		}
	}
	return nil
}

// expect checks the severity of the wanted kernel trace codes and that no
// other one is reported.
func expect(t *testing.T, r *model.Report, want map[string]model.Severity) {
	t.Helper()
	for code, sev := range want {
		if f := finding(r, code); f == nil || f.Severity != sev {
			t.Errorf("want %s %s, got %+v", sev, code, f)
		}
	}
	for _, f := range r.Findings {
		if _, ok := want[f.Code]; !ok && strings.HasPrefix(f.Code, "KTRACE") {
			t.Errorf("unexpected %s %s: %s", f.Severity, f.Code, f.Detail)
		}
	}
}

func flow(t *testing.T, r *model.Report) model.KernelFlow {
	t.Helper()
	if len(r.KernelTrace.Flows) != 1 {
		t.Fatalf("want one flow, got %+v", r.KernelTrace.Flows)
	}
	return r.KernelTrace.Flows[0]
}

const (
	clientIP  = "198.51.100.1"
	serverIP  = "198.51.100.2"
	remoteIP  = "203.0.113.9"
	clientIP6 = "2001:db8::1"
	serverIP6 = "2001:db8::2"
)

type lab struct {
	t    *testing.T
	a, b netns.NsHandle
	a1   int // index of the client side veth in a
}

// newLab joins two fresh namespaces with a veth pair. The calling goroutine
// stays locked to its thread, which ends up in namespace a.
func newLab(t *testing.T) *lab {
	t.Helper()
	runtime.LockOSThread() // never unlocked: the thread dies with the test
	l := &lab{t: t}
	var err error
	// A private /sys, as "ip netns exec" makes one: it belongs to the network
	// namespace in which it is mounted.
	must(t, unix.Unshare(unix.CLONE_NEWNS))
	must(t, unix.Mount("none", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	l.b, err = netns.New()
	must(t, err)
	l.a, err = netns.New()
	must(t, err)
	t.Cleanup(func() { l.a.Close(); l.b.Close() })
	must(t, unix.Mount("sysfs", "/sys", "sysfs", 0, ""))
	must(t, unix.Mount("securityfs", "/sys/kernel/security", "securityfs", 0, ""))
	lo, err := netlink.LinkByName("lo")
	must(t, err)
	must(t, netlink.LinkSetUp(lo))
	l.a1 = l.veth("a1", "b1", clientIP, serverIP)
	return l
}

func (l *lab) in(ns netns.NsHandle, f func()) {
	l.t.Helper()
	must(l.t, netns.Set(ns))
	f()
	must(l.t, netns.Set(l.a))
}

func (l *lab) veth(a, b, ipA, ipB string) int {
	l.t.Helper()
	la := netlink.NewLinkAttrs()
	la.Name = a
	must(l.t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: la, PeerName: b, PeerNamespace: netlink.NsFd(l.b)}))
	up := func(name, ip string) int {
		k, err := netlink.LinkByName(name)
		must(l.t, err)
		must(l.t, netlink.LinkSetUp(k))
		if ip != "" {
			ad, err := netlink.ParseAddr(ip + "/24")
			must(l.t, err)
			must(l.t, netlink.AddrAdd(k, ad))
		}
		return k.Attrs().Index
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

// neigh pins the MAC address of the server, so that nothing waits for ARP.
func (l *lab) neigh() {
	l.t.Helper()
	var hw net.HardwareAddr
	l.in(l.b, func() {
		k, err := netlink.LinkByName("b1")
		must(l.t, err)
		hw = k.Attrs().HardwareAddr
	})
	must(l.t, netlink.NeighSet(&netlink.Neigh{LinkIndex: l.a1, State: netlink.NUD_PERMANENT, IP: net.ParseIP(serverIP), HardwareAddr: hw}))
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

// listener returns a listening socket in ns.
func (l *lab) listener(ns netns.NsHandle, ip string, port int) (fd int) {
	l.t.Helper()
	l.in(ns, func() {
		var err error
		fd, err = unix.Socket(ipDomain(ip), unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		must(l.t, err)
		must(l.t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
		must(l.t, unix.Bind(fd, sockaddr(ip, port)))
		must(l.t, unix.Listen(fd, 1024))
	})
	return fd
}

func (l *lab) listen(ns netns.NsHandle, ip string, port int) {
	l.t.Helper()
	fd := l.listener(ns, ip, port)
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
}

// connect runs on the calling thread so that the socket is in its namespace.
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

// connectRole is a separate process: it waits for a line on stdin and then
// opens connections as NPD_CONNECT="ip port count;…" says.
func connectRole() {
	runtime.LockOSThread()
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
	if p := os.Getenv("NPD_SETUID"); p != "" {
		// The same process, with the credentials of another user from here on.
		_ = unix.Exec(p, []string{p}, []string{"NPD_ROLE=connect", "NPD_CONNECT=" + os.Getenv("NPD_CONNECT")})
	}
	for _, job := range strings.Split(os.Getenv("NPD_CONNECT"), ";") {
		f := strings.Fields(job)
		port, _ := strconv.Atoi(f[1])
		n, _ := strconv.Atoi(f[2])
		for i := 0; i < n; i++ {
			_ = connect(f[0], port, 5*time.Second)
		}
	}
	_, _ = os.Stdin.Read(b[:]) // stay until the test is done
}

// table starts an nftables transaction with one chain in namespace a or b.
func (l *lab) nft(ns netns.NsHandle, typ nftables.ChainType, hook *nftables.ChainHook, prio *nftables.ChainPriority, port uint16, then ...expr.Any) {
	l.t.Helper()
	c, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	must(l.t, err)
	tb := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv4, Name: "npd"})
	ch := c.AddChain(&nftables.Chain{Name: "c", Table: tb, Type: typ, Hooknum: hook, Priority: prio})
	c.AddRule(&nftables.Rule{Table: tb, Chain: ch, Exprs: append([]expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, port)},
	}, then...)})
	must(l.t, c.Flush())
}

func (l *lab) nftDrop(ns netns.NsHandle, hook *nftables.ChainHook, port uint16) {
	l.t.Helper()
	l.nft(ns, nftables.ChainTypeFilter, hook, nftables.ChainPriorityFilter, port, &expr.Verdict{Kind: expr.VerdictDrop})
}

// nftDrop6 is the same for IPv6.
func (l *lab) nftDrop6(ns netns.NsHandle, hook *nftables.ChainHook, port uint16) {
	l.t.Helper()
	c, err := nftables.New(nftables.WithNetNSFd(int(ns)))
	must(l.t, err)
	tb := c.AddTable(&nftables.Table{Family: nftables.TableFamilyIPv6, Name: "npd6"})
	ch := c.AddChain(&nftables.Chain{Name: "c", Table: tb, Type: nftables.ChainTypeFilter, Hooknum: hook,
		Priority: nftables.ChainPriorityFilter})
	c.AddRule(&nftables.Rule{Table: tb, Chain: ch, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binary.BigEndian.AppendUint16(nil, port)},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}})
	must(l.t, c.Flush())
}

// tun creates a TUN device in ns.
func (l *lab) tun(ns netns.NsHandle, name, cidr string) (fd int) {
	l.t.Helper()
	l.in(ns, func() {
		var err error
		fd, err = unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		must(l.t, err)
		ifr, err := unix.NewIfreq(name)
		must(l.t, err)
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		must(l.t, unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr))
		k, err := netlink.LinkByName(name)
		must(l.t, err)
		must(l.t, netlink.LinkSetUp(k))
	})
	l.addr(ns, name, cidr)
	return fd
}

// pump hands every packet read from fd to f until the test ends.
func (l *lab) pump(fd int, f func([]byte)) {
	done, stopped := make(chan struct{}), make(chan struct{})
	l.t.Cleanup(func() { close(done); <-stopped; unix.Close(fd) })
	go func() {
		defer close(stopped)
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
			if n, err := unix.Read(fd, buf); err == nil {
				f(buf[:n])
			}
		}
	}()
}

// synAck answers an IPv4 SYN the way a local proxy does; nil for other packets.
func synAck(p []byte) []byte {
	sum := func(b []byte, s uint32) uint16 {
		for i := 0; i+1 < len(b); i += 2 {
			s += uint32(b[i])<<8 | uint32(b[i+1])
		}
		for s>>16 != 0 {
			s = s&0xffff + s>>16
		}
		return ^uint16(s)
	}
	if len(p) < 40 || p[0] != 0x45 || p[9] != 6 || p[33]&0x12 != 0x02 {
		return nil
	}
	r := make([]byte, 40)
	r[0], r[3], r[8], r[9] = 0x45, 40, 64, 6
	copy(r[12:16], p[16:20])
	copy(r[16:20], p[12:16])
	binary.BigEndian.PutUint16(r[10:], sum(r[:20], 0))
	copy(r[20:22], p[22:24])
	copy(r[22:24], p[20:22])
	binary.BigEndian.PutUint32(r[24:], 1)
	binary.BigEndian.PutUint32(r[28:], binary.BigEndian.Uint32(p[24:])+1)
	r[32], r[33], r[34] = 0x50, 0x12, 0xff
	// Pseudo header: addresses, protocol 6, TCP length 20.
	binary.BigEndian.PutUint16(r[36:], sum(r[12:], 6+20))
	return r
}
