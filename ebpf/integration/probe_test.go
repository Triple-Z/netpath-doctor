//go:build linux

package integration

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

func TestHandshake(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7001)
	r := probe(t, serverIP+":7001")
	expect(t, r, nil)
	f := flow(t, r)
	if f.SynSent != 1 || f.EgressIface != "a1" || f.ReplyIface != "a1" || !f.SameNetNS || len(f.Drops) != 0 ||
		f.RemoteAddr != serverIP+":7001" || !strings.HasPrefix(f.LocalAddr, clientIP+":") {
		t.Errorf("%+v", f)
	}
}

func TestHandshakeIPv6(t *testing.T) {
	l := newLab(t)
	l.addr(l.a, "a1", clientIP6+"/64")
	l.addr(l.b, "b1", serverIP6+"/64")
	l.listen(l.b, serverIP6, 7002)
	r := probe(t, "["+serverIP6+"]:7002")
	expect(t, r, nil)
	if f := flow(t, r); f.SynSent != 1 || f.EgressIface != "a1" || f.ReplyIface != "a1" || f.RemoteAddr != "["+serverIP6+"]:7002" {
		t.Errorf("%+v", f)
	}
}

func TestLocalNftDrop(t *testing.T) {
	l := newLab(t)
	l.listen(l.b, serverIP, 7003)
	l.nftDrop(l.a, nftables.ChainHookOutput, 7003)
	r := probe(t, serverIP+":7003")
	expect(t, r, map[string]model.Severity{"KTRACE_LOCAL_DROP": model.SevCritical})
	dropped(t, r, "egress", "", "NETFILTER_DROP")
	if f := flow(t, r); f.SynSent != 0 || f.Retransmits < 1 || f.Outcome != "timeout" {
		t.Errorf("%+v", f)
	}
}

func dropped(t *testing.T, r *model.Report, direction, iface string, reasons ...string) {
	t.Helper()
	for _, d := range flow(t, r).Drops {
		for _, want := range reasons {
			if d.Reason == want && d.Direction == direction && d.Iface == iface {
				return
			}
		}
	}
	t.Errorf("no %s drop %v on %q: %+v", direction, reasons, iface, flow(t, r).Drops)
}

// A drop on the far side must not look like a local one.
func TestRemoteDrop(t *testing.T) {
	l := newLab(t)
	l.nftDrop(l.b, nftables.ChainHookInput, 7004)
	r := probe(t, serverIP+":7004")
	expect(t, r, map[string]model.Severity{"KTRACE_SYN_NO_REPLY": model.SevWarn})
	if f := flow(t, r); f.SynSent < 2 || f.EgressIface != "a1" || len(f.Drops) != 0 {
		t.Errorf("%+v", f)
	}
}

func TestRefused(t *testing.T) {
	newLab(t)
	r := probe(t, serverIP+":7005")
	expect(t, r, map[string]model.Severity{"KTRACE_RST_RECEIVED": model.SevWarn})
	if f := flow(t, r); f.Outcome != "refused" || f.Reset != "received" || f.ReplyIface != "a1" {
		t.Errorf("%+v", f)
	}
}

// The SYN leaves through a1 and the SYN-ACK comes back through a2.
func TestReversePathFilter(t *testing.T) {
	l := newLab(t)
	l.veth("a2", "b2", "", "")
	mac := func(name string) (net.HardwareAddr, int) {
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
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: l.a1, Dst: dst, Gw: net.ParseIP(serverIP)}))
	l.neigh()
	l.listen(l.b, remoteIP, 7006)
	r := probe(t, remoteIP+":7006")
	expect(t, r, map[string]model.Severity{"KTRACE_LOCAL_DROP": model.SevCritical})
	dropped(t, r, "ingress", "a2", "IP_RPFILTER")
}

// A program behind a TUN completes the handshake by itself.
func TestTUNAnswers(t *testing.T) {
	l := newLab(t)
	fd := l.tun(l.a, "tun0", "192.0.2.1/24")
	l.pump(fd, func(p []byte) {
		if r := synAck(p); r != nil {
			_, _ = unix.Write(fd, r)
		}
	})
	r := probe(t, "192.0.2.9:7007")
	expect(t, r, map[string]model.Severity{"KTRACE_TUN_HANDLED": model.SevInfo})
	if f := flow(t, r); f.EgressIface != "tun0" || f.ReplyIface != "tun0" {
		t.Errorf("%+v", f)
	}
	// On a fake-IP the evidence joins the existing finding instead.
	r = probe(t, "192.0.2.9:7007", "--fakeip-range", "192.0.2.0/24")
	expect(t, r, nil)
	if f := finding(r, "TCP_ANSWERED_LOCALLY"); f == nil || !strings.Contains(f.Detail, "tun0") {
		t.Errorf("%+v", f)
	}
}

// An ordinary tunnel looks the same from here and must not be called a fake.
func TestTunnelForwarding(t *testing.T) {
	l := newLab(t)
	ta, tb := l.tun(l.a, "tun0", "192.0.2.1/24"), l.tun(l.b, "tun1", "192.0.2.2/24")
	l.pump(ta, func(p []byte) { _, _ = unix.Write(tb, p) })
	l.pump(tb, func(p []byte) { _, _ = unix.Write(ta, p) })
	l.listen(l.b, "192.0.2.2", 7008)
	r := probe(t, "192.0.2.2:7008")
	expect(t, r, map[string]model.Severity{"KTRACE_TUN_HANDLED": model.SevInfo})
	if finding(r, "TCP_ANSWERED_LOCALLY") != nil {
		t.Error("a normal tunnel was called a local answer")
	}
}

// A transparent proxy: the packet goes somewhere else than the socket thinks.
func TestNATRedirect(t *testing.T) {
	l := newLab(t)
	l.listen(l.a, "0.0.0.0", 7892)
	l.nft(l.a, nftables.ChainTypeNAT, nftables.ChainHookOutput, nftables.ChainPriorityNATDest, 7009,
		&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(7892)},
		&expr.Redir{RegisterProtoMin: 1, RegisterProtoMax: 1})
	r := probe(t, serverIP+":7009")
	expect(t, r, map[string]model.Severity{"KTRACE_DST_REWRITTEN": model.SevInfo})
	if f := flow(t, r); f.WireAddr != "127.0.0.1:7892" || f.EgressIface != "lo" || f.ReplyIface != "lo" {
		t.Errorf("%+v", f)
	}
}

// A firewall mark reroutes the SYN, which "ip route get" cannot know.
func TestRouteMismatch(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("no ip command to predict the route with")
	}
	l := newLab(t)
	a2 := l.veth("a2", "b2", "198.51.101.1", "198.51.101.2")
	_, dst, _ := net.ParseCIDR(remoteIP + "/32")
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: l.a1, Dst: dst, Gw: net.ParseIP(serverIP)}))
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: a2, Dst: dst, Gw: net.ParseIP("198.51.101.2"), Table: 100}))
	rule := netlink.NewRule()
	rule.Mark, rule.Table, rule.Priority = 7, 100, 100
	must(t, netlink.RuleAdd(rule))
	l.nft(l.a, nftables.ChainTypeRoute, nftables.ChainHookOutput, nftables.ChainPriorityMangle, 7010,
		&expr.Immediate{Register: 1, Data: binaryutil.NativeEndian.PutUint32(7)},
		&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1})
	r := probe(t, remoteIP+":7010")
	if f := finding(r, "KTRACE_ROUTE_MISMATCH"); f == nil || !strings.Contains(f.Detail, "a1") || !strings.Contains(f.Detail, "a2") {
		t.Errorf("%+v", f)
	}
}

// The remaining drop reasons a conclusion is drawn from. Two are not covered:
// PKT_TOO_BIG, because a SYN fits into every MTU, and IP_OUTNOROUTES, because a
// retransmission that finds no route fails before there is a packet to drop.
func TestDropReasons(t *testing.T) {
	critical := map[string]model.Severity{"KTRACE_LOCAL_DROP": model.SevCritical}
	tcDrop := func(l *lab, parent uint32) {
		must(l.t, netlink.QdiscAdd(&netlink.GenericQdisc{QdiscType: "clsact", QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: l.a1, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}}))
		must(l.t, netlink.FilterAdd(&netlink.MatchAll{
			FilterAttrs: netlink.FilterAttrs{LinkIndex: l.a1, Parent: parent, Priority: 1, Protocol: unix.ETH_P_IP},
			Actions:     []netlink.Action{&netlink.GenericAction{ActionAttrs: netlink.ActionAttrs{Action: netlink.TC_ACT_SHOT}}},
		}))
	}
	t.Run("TC_EGRESS", func(t *testing.T) {
		l := newLab(t)
		l.neigh()
		tcDrop(l, netlink.HANDLE_MIN_EGRESS)
		r := probe(t, serverIP+":7011")
		expect(t, r, critical)
		dropped(t, r, "egress", "a1", "TC_EGRESS")
	})
	t.Run("TC_INGRESS", func(t *testing.T) {
		l := newLab(t)
		l.neigh()
		l.listen(l.b, serverIP, 7012)
		tcDrop(l, netlink.HANDLE_MIN_INGRESS)
		r := probe(t, serverIP+":7012")
		expect(t, r, critical)
		dropped(t, r, "ingress", "a1", "TC_INGRESS")
	})
	t.Run("QDISC_DROP", func(t *testing.T) {
		l := newLab(t)
		l.neigh()
		req := nl.NewNetlinkRequest(unix.RTM_NEWQDISC, unix.NLM_F_CREATE|unix.NLM_F_REPLACE|unix.NLM_F_ACK)
		req.AddData(&nl.TcMsg{Family: nl.FAMILY_ALL, Ifindex: int32(l.a1), Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT})
		req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated("pfifo")))
		req.AddData(nl.NewRtAttr(nl.TCA_OPTIONS, make([]byte, 4))) // limit 0
		_, err := req.Execute(unix.NETLINK_ROUTE, 0)
		must(t, err)
		r := probe(t, serverIP+":7013")
		// Newer kernels name the queue's own reason, which is reported in the
		// JSON but not (yet) turned into a conclusion.
		dropped(t, r, "egress", "a1", "QDISC_DROP", "QDISC_OVERLIMIT")
		if flow(t, r).Drops[0].Reason == "QDISC_DROP" {
			expect(t, r, critical)
		} else {
			expect(t, r, nil)
		}
	})
	t.Run("NEIGH_FAILED", func(t *testing.T) {
		newLab(t)
		r := probe(t, "198.51.100.77:7014", "--timeout", "5s")
		expect(t, r, critical)
		dropped(t, r, "egress", "a1", "NEIGH_FAILED")
	})
	t.Run("BPF_CGROUP_EGRESS", func(t *testing.T) {
		cg := cgroup(t)
		prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.CGroupSKB, AttachType: ebpf.AttachCGroupInetEgress, License: "MIT",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
		must(t, err)
		defer prog.Close()
		ln, err := link.AttachCgroup(link.CgroupOptions{Path: cg, Attach: ebpf.AttachCGroupInetEgress, Program: prog})
		must(t, err)
		defer ln.Close()
		newLab(t)
		dir, err := os.Open(cg)
		must(t, err)
		defer dir.Close()
		c := doctor("--ebpf", "--no-http", "--timeout", "1500ms", serverIP+":7016")
		c.SysProcAttr = &unix.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
		r := report(t, c)
		expect(t, r, critical)
		dropped(t, r, "egress", "a1", "BPF_CGROUP_EGRESS")
	})
}

// cgroup creates a cgroup v2 directory that is removed after the test.
func cgroup(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	must(t, unix.Mount("none", root, "cgroup2", 0, ""))
	t.Cleanup(func() { _ = unix.Unmount(root, unix.MNT_DETACH) })
	dir := filepath.Join(root, fmt.Sprintf("npd-%d", os.Getpid()))
	must(t, os.Mkdir(dir, 0o755))
	t.Cleanup(func() { _ = os.Remove(dir) })
	return dir
}

// A healthy HTTPS target produces nothing critical.
func TestHTTPS(t *testing.T) {
	l := newLab(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "npd test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP(serverIP)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	must(t, err)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	must(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))

	f := os.NewFile(uintptr(l.listener(l.b, serverIP, 8443)), "listener")
	ln, err := net.FileListener(f)
	must(t, err)
	f.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") }),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { srv.Close() })

	c := doctor("--ebpf", "https://"+serverIP+":8443/")
	c.Env = append(c.Env, "SSL_CERT_FILE="+ca)
	r := report(t, c)
	if r.KernelTrace == nil || r.KernelTrace.Status != "ok" {
		t.Fatalf("%+v", r.KernelTrace)
	}
	expect(t, r, nil)
	for _, x := range r.Findings {
		if x.Severity == model.SevCritical && x.Code != "TLS_MITM" { // the test certificate is self-signed
			t.Errorf("critical %s: %s", x.Code, x.Detail)
		}
	}
	if finding(r, "HTTP_OK") == nil {
		t.Error("the HTTPS probes did not run")
	}
}

// A TCP fragment that is not the first one cannot be read by the programs. It
// may have been the answer, so "not seen" proves nothing any more.
func TestUnparsedPacket(t *testing.T) {
	l := newLab(t)
	l.nftDrop(l.b, nftables.ChainHookInput, 7601) // the server never answers
	c := doctor("--ebpf", "--no-http", "--timeout", "1500ms", serverIP+":7601")
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	must(t, c.Start())
	waitLoaded(t, 4)
	must(t, sendFragment(t, l))
	must(t, c.Wait())
	r := &model.Report{}
	must(t, json.Unmarshal(out.Bytes(), r))
	kt := r.KernelTrace
	if kt == nil || kt.Status != "ok" || kt.LostEvents != 0 || kt.UnparsedPackets == 0 {
		t.Fatalf("%+v", kt)
	}
	if finding(r, "KTRACE_SYN_NO_REPLY") != nil {
		t.Error("absence was claimed although a packet could not be read")
	}
	if len(kt.Flows) != 1 || kt.Flows[0].SynSent == 0 {
		t.Errorf("%+v", kt.Flows)
	}
}

// sendFragment sends a TCP fragment that is not the first one from b to a.
func sendFragment(t *testing.T, l *lab) error {
	t.Helper()
	p := make([]byte, 20+20)
	p[0] = 0x45 // version 4, 20 bytes
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[6], p[7] = 0x00, 0x40 // fragment offset 8 bytes, no more fragments
	p[8], p[9] = 64, 6      // TTL, TCP
	copy(p[12:16], net.ParseIP(serverIP).To4())
	copy(p[16:20], net.ParseIP(clientIP).To4())
	tcp := p[20:]
	binary.BigEndian.PutUint16(tcp[0:], 7601)
	binary.BigEndian.PutUint16(tcp[2:], 40000)
	tcp[12], tcp[13] = 5<<4, 0x12 // data offset, SYN|ACK
	var err error
	l.in(l.b, func() {
		var fd int
		if fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW); err != nil {
			return
		}
		defer unix.Close(fd)
		var a [4]byte
		copy(a[:], net.ParseIP(clientIP).To4())
		err = unix.Sendto(fd, p, 0, &unix.SockaddrInet4{Addr: a})
	})
	return err
}

// A reply that still carries its VLAN tag is read: at the receiving hook the
// tag is in front of the IP header when the kernel has not removed it yet.
func TestVLANReply(t *testing.T) {
	l := newLab(t)
	vlan := func(ns netns.NsHandle, parent, name, ip string) (err error) {
		l.in(ns, func() {
			var p, k netlink.Link
			if p, err = netlink.LinkByName(parent); err != nil {
				return
			}
			if err = netlink.LinkAdd(&netlink.Vlan{
				LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: p.Attrs().Index},
				VlanId:    100,
			}); err != nil {
				return
			}
			if k, err = netlink.LinkByName(name); err != nil {
				return
			}
			if err = netlink.LinkSetUp(k); err != nil {
				return
			}
			var old []netlink.Addr
			if old, err = netlink.AddrList(p, netlink.FAMILY_V4); err != nil {
				return
			}
			for _, a := range old {
				if err = netlink.AddrDel(p, &a); err != nil {
					return
				}
			}
			var ad *netlink.Addr
			if ad, err = netlink.ParseAddr(ip + "/24"); err != nil {
				return
			}
			err = netlink.AddrAdd(k, ad)
		})
		return err
	}
	if err := vlan(l.a, "a1", "a1.100", clientIP); err != nil {
		t.Skipf("this kernel has no VLAN support: %v", err)
	}
	must(t, vlan(l.b, "b1", "b1.100", serverIP))
	var hw net.HardwareAddr
	l.in(l.b, func() {
		k, err := netlink.LinkByName("b1")
		must(t, err)
		hw = k.Attrs().HardwareAddr
	})
	l.in(l.a, func() {
		k, err := netlink.LinkByName("a1.100")
		must(t, err)
		must(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: k.Attrs().Index, State: netlink.NUD_PERMANENT,
			IP: net.ParseIP(serverIP), HardwareAddr: hw}))
	})
	// Without the offload the tag stays in the packet.
	if _, err := exec.LookPath("ethtool"); err == nil {
		for _, dev := range []struct {
			ns   netns.NsHandle
			name string
		}{{l.a, "a1"}, {l.b, "b1"}} {
			l.in(dev.ns, func() {
				if out, err := exec.Command("ethtool", "-K", dev.name, "rxvlan", "off", "txvlan", "off").CombinedOutput(); err != nil {
					t.Logf("ethtool %s: %v %s", dev.name, err, out)
				}
			})
		}
	} else {
		t.Log("no ethtool: the tag is taken off by the driver")
	}
	l.listen(l.b, serverIP, 7602)
	r := probe(t, serverIP+":7602")
	expect(t, r, nil)
	f := flow(t, r)
	if !f.ReplySeen || f.ReplyIface != "a1" || f.EgressIface != "a1.100" {
		t.Errorf("%+v", f)
	}
	if r.KernelTrace.UnparsedPackets != 0 {
		t.Errorf("%d packets could not be read", r.KernelTrace.UnparsedPackets)
	}
}
