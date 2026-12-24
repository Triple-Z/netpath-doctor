package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// echoListener accepts connections and immediately writes one byte, so the
// kernel has a real RTT sample to report.
func echoListener(t *testing.T) (net.Listener, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("x"))
			}()
		}
	}()
	return l, l.Addr().(*net.TCPAddr).Port
}

// TestDialTCPRecordsKernelNumbers pins the contract of the new probe fields:
// Linux reports them, every other platform reports nothing at all (never a
// misleading zero).
func TestDialTCPRecordsKernelNumbers(t *testing.T) {
	_, port := echoListener(t)
	res := DialTCP(context.Background(), TCPOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
	if !res.OK {
		t.Fatalf("DialTCP failed: %s", res.Err)
	}

	if runtime.GOOS != "linux" {
		if res.RTTMs != nil || res.Retransmits != nil || res.RTTScope != "" {
			t.Fatalf("%s has no TCP_INFO support in the standard library, nothing may be reported: %+v", runtime.GOOS, res)
		}
		return
	}

	if res.Retransmits == nil {
		t.Fatal("Linux must record the retransmission counter")
	}
	if *res.Retransmits != 0 {
		t.Fatalf("a clean handshake must report 0 retransmissions, got %d", *res.Retransmits)
	}
	if res.RTTScope != model.RTTScopeTarget {
		t.Fatalf("RTTScope = %q, want %q", res.RTTScope, model.RTTScopeTarget)
	}
	if res.RTTMs != nil && (*res.RTTMs < 0 || *res.RTTMs > 10_000) {
		t.Fatalf("rtt_ms = %v, want a sane value", *res.RTTMs)
	}
	t.Logf("loopback probe: rtt_ms=%v retransmits=%d scope=%s", rttOf(res), *res.Retransmits, res.RTTScope)
}

// rttOf renders an optional RTT for a log line without dereferencing nil.
func rttOf(res model.TCPResult) string {
	if res.RTTMs == nil {
		return "n/a"
	}
	return strconv.FormatFloat(*res.RTTMs, 'f', 3, 64)
}

// TestTCPInfoReadsTheKernelStruct proves the byte offsets are right: after a
// real data exchange the smoothed RTT must be a positive, sane number of
// microseconds and the retransmission counter must still be zero.
func TestTCPInfoReadsTheKernelStruct(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("TCP_INFO is only read on Linux")
	}
	_, port := echoListener(t)
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read: %v", err)
	}

	rttUs, retrans, ok := tcpInfo(conn)
	if !ok {
		t.Fatal("TCP_INFO must be readable on a live TCP socket")
	}
	if rttUs == 0 {
		t.Fatal("after a data exchange the kernel must have an RTT sample")
	}
	if rttUs > 10_000_000 {
		t.Fatalf("rtt = %dµs, that is not a loopback RTT — the struct offset is wrong", rttUs)
	}
	if retrans != 0 {
		t.Fatalf("retransmissions = %d, want 0", retrans)
	}
}

// A connection that never opened has no socket to ask, so every kernel field
// must stay absent.
func TestDialTCPFailedProbeHasNoKernelNumbers(t *testing.T) {
	port := freePort(t)
	res := DialTCP(context.Background(), TCPOptions{Host: "127.0.0.1", Port: port, Timeout: time.Second})
	if res.OK {
		t.Fatal("connecting to a closed port must fail")
	}
	if res.RTTMs != nil || res.Retransmits != nil || res.RTTScope != "" {
		t.Fatalf("a failed probe must report no kernel numbers: %+v", res)
	}
}

// A probe that went through the environment proxy only ever measured the hop to
// the proxy. The scope must say so, so nobody reads it as the RTT to the target.
func TestDialTCPViaProxyIsScopedToTheProxy(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1024)
				if _, err := c.Read(buf); err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				time.Sleep(50 * time.Millisecond)
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 443, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("http://127.0.0.1:%d", port),
	})
	if !res.OK {
		t.Fatalf("proxy dial failed: %s", res.Err)
	}
	if res.Mode != "proxy" {
		t.Fatalf("Mode = %q, want proxy", res.Mode)
	}
	if runtime.GOOS != "linux" {
		if res.RTTScope != "" || res.RTTMs != nil || res.Retransmits != nil {
			t.Fatalf("no kernel numbers may be reported here: %+v", res)
		}
		return
	}
	if res.RTTScope != model.RTTScopeProxy {
		t.Fatalf("RTTScope = %q, want %q — a proxy hop must never be scoped to the target", res.RTTScope, model.RTTScopeProxy)
	}
}

// "Unavailable" must be an absent field, never a zero.
func TestKernelNumbersAreOmittedWhenUnavailable(t *testing.T) {
	b, err := json.Marshal(model.TCPResult{Mode: "direct", OK: true, DurationMs: 1})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, field := range []string{"rtt_ms", "retransmits", "rtt_scope"} {
		if strings.Contains(string(b), field) {
			t.Fatalf("%s must be omitted when it was not measured: %s", field, b)
		}
	}

	rtt, retrans := 1.5, 0
	b, err = json.Marshal(model.TCPResult{
		Mode: "direct", OK: true, RTTMs: &rtt, Retransmits: &retrans, RTTScope: model.RTTScopeTarget,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, field := range []string{`"rtt_ms":1.5`, `"retransmits":0`, `"rtt_scope":"target"`} {
		if !strings.Contains(string(b), field) {
			t.Fatalf("measured numbers must be emitted (a measured 0 is a real value): %s", b)
		}
	}
}
