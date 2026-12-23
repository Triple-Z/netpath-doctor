package probe

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
)

// ---------------------------------------------------------- proxy auth

func TestHTTPConnectHandshakeSendsProxyAuthorization(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port

	authSeen := make(chan string, 4)
	targetSeen := make(chan string, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				authSeen <- req.Header.Get("Proxy-Authorization")
				targetSeen <- req.RequestURI
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 443, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("http://alice:s3cr3t@127.0.0.1:%d", port),
	})
	if !res.OK {
		t.Fatalf("authenticated CONNECT failed: %s", res.Err)
	}

	select {
	case auth := <-authSeen:
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t"))
		if auth != want {
			t.Fatalf("Proxy-Authorization = %q, want %q", auth, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the proxy never received a CONNECT request")
	}
	if got := <-targetSeen; got != "example.com:443" {
		t.Fatalf("CONNECT target = %q, want example.com:443", got)
	}
}

func TestHTTPConnectHandshakeWithoutCredentialsSendsNoAuthHeader(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port

	authSeen := make(chan string, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				authSeen <- req.Header.Get("Proxy-Authorization")
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 443, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("http://127.0.0.1:%d", port),
		Lang:  i18n.LangZH,
	})
	if !res.OK {
		t.Fatalf("plain CONNECT failed: %s", res.Err)
	}
	if got := <-authSeen; got != "" {
		t.Fatalf("Proxy-Authorization must be absent without credentials, got %q", got)
	}
}

func TestHTTPConnectHandshakeExplainsProxyAuthRequired(t *testing.T) {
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
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"))
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 443, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("http://127.0.0.1:%d", port),
		Lang:  i18n.LangZH,
	})
	if res.OK {
		t.Fatal("a 407 CONNECT response must fail the probe")
	}
	if !strings.Contains(res.Err, "407") || !strings.Contains(res.Err, "认证") {
		t.Fatalf("err = %q, want it to mention 407 and authentication", res.Err)
	}

	// The same failure must read as pure English when the report is English.
	en := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 443, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("http://127.0.0.1:%d", port),
		Lang:  i18n.LangEN,
	})
	if !strings.Contains(en.Err, "407") || !strings.Contains(en.Err, "authentication") {
		t.Fatalf("err = %q, want it to mention 407 and authentication", en.Err)
	}
	if cjkRe.MatchString(en.Err) {
		t.Fatalf("the English error must not contain CJK: %q", en.Err)
	}
}

// socks5AuthServer is a minimal RFC 1928 + RFC 1929 server that requires
// username/password authentication.
func socks5AuthServer(t *testing.T, l net.Listener, wantUser, wantPass string, authResult byte, connected chan<- bool) {
	t.Helper()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				if head[0] != 0x05 {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				offersUserPass := false
				for _, m := range methods {
					if m == 0x02 {
						offersUserPass = true
					}
				}
				if !offersUserPass {
					_, _ = c.Write([]byte{0x05, 0xff})
					return
				}
				_, _ = c.Write([]byte{0x05, 0x02})

				// RFC 1929 sub-negotiation.
				ver := make([]byte, 2)
				if _, err := io.ReadFull(c, ver); err != nil {
					return
				}
				if ver[0] != 0x01 {
					return
				}
				user := make([]byte, int(ver[1]))
				if _, err := io.ReadFull(c, user); err != nil {
					return
				}
				plen := make([]byte, 1)
				if _, err := io.ReadFull(c, plen); err != nil {
					return
				}
				pass := make([]byte, int(plen[0]))
				if _, err := io.ReadFull(c, pass); err != nil {
					return
				}
				if string(user) != wantUser || string(pass) != wantPass {
					_, _ = c.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = c.Write([]byte{0x01, authResult})
				if authResult != 0x00 {
					return
				}

				reqHead := make([]byte, 5)
				if _, err := io.ReadFull(c, reqHead); err != nil {
					return
				}
				host := make([]byte, int(reqHead[4]))
				if _, err := io.ReadFull(c, host); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00})
				connected <- true
			}()
		}
	}()
}

func TestSocks5HandshakeWithUserPassAuth(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port

	connected := make(chan bool, 1)
	socks5AuthServer(t, l, "bob", "hunter2", 0x00, connected)

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 22, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("socks5://bob:hunter2@127.0.0.1:%d", port),
	})
	if !res.OK {
		t.Fatalf("socks5 auth dial failed: %s", res.Err)
	}
	select {
	case <-connected:
	case <-time.After(2 * time.Second):
		t.Fatal("the server never saw a CONNECT request")
	}
}

func TestSocks5HandshakeRejectsBadCredentials(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port

	socks5AuthServer(t, l, "bob", "hunter2", 0x00, make(chan bool, 1))

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 22, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("socks5://bob:wrong@127.0.0.1:%d", port),
	})
	if res.OK {
		t.Fatal("bad credentials must fail the probe")
	}
	if !strings.Contains(res.Err, "authentication failed") {
		t.Fatalf("err = %q, want an authentication failure", res.Err)
	}
}

func TestSocks5ServerRejectingAllMethods(t *testing.T) {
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
				buf := make([]byte, 16)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte{0x05, 0xff})
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 22, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("socks5://127.0.0.1:%d", port),
	})
	if res.OK {
		t.Fatal("a server that rejects every method must fail the probe")
	}
	if !strings.Contains(res.Err, "rejected every offered authentication method") {
		t.Fatalf("err = %q", res.Err)
	}
}

// ---------------------------------------------------------- https proxy

func TestDialViaProxyHTTPSWrapsTheProxyHopInTLS(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port

	firstByte := make(chan byte, 1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1)
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				select {
				case firstByte <- buf[0]:
				default:
				}
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 443, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("https://127.0.0.1:%d", port),
	})
	if res.OK {
		t.Fatal("a proxy that never answers the handshake must not succeed")
	}
	if !strings.Contains(res.Err, "TLS handshake failed") {
		t.Fatalf("err = %q, want the outer TLS handshake to be reported", res.Err)
	}
	select {
	case b := <-firstByte:
		// 0x16 is the TLS handshake record type; 'C' would mean we leaked a
		// plaintext CONNECT onto the wire.
		if b != 0x16 {
			t.Fatalf("first byte on the wire = 0x%02x, want a TLS ClientHello (0x16)", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the proxy hop never received any bytes")
	}
}

func TestProxyCredentialsAndScheme(t *testing.T) {
	tests := []struct {
		raw        string
		wantScheme string
		wantUser   string
		wantPass   string
	}{
		{"http://127.0.0.1:7890", "http", "", ""},
		{"127.0.0.1:7890", "http", "", ""},
		{"https://user:pw@proxy.example:8443", "https", "user", "pw"},
		{"socks5://u@127.0.0.1:1080", "socks5", "u", ""},
		{"", "", "", ""},
	}
	for _, tc := range tests {
		if got := proxyScheme(tc.raw); got != tc.wantScheme {
			t.Errorf("proxyScheme(%q) = %q, want %q", tc.raw, got, tc.wantScheme)
		}
		user, pass := proxyCredentials(tc.raw)
		if user != tc.wantUser || pass != tc.wantPass {
			t.Errorf("proxyCredentials(%q) = %q/%q, want %q/%q", tc.raw, user, pass, tc.wantUser, tc.wantPass)
		}
	}
}

// ------------------------------------------------------------------ SSE

func TestProbeSSESilentStreamReturnsAtHold(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/silent", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		// Keep the stream open and completely silent until the client hangs up.
		<-r.Context().Done()
	})
	_, port := newTestServer(t, mux)

	u, _ := url.Parse(fmt.Sprintf("https://127.0.0.1:%d/silent", port))
	start := time.Now()
	res := ProbeSSE(context.Background(), SSEOptions{
		URL: u, Timeout: 6 * time.Second, HoldFor: 300 * time.Millisecond,
		Insecure: true, Lang: i18n.LangZH,
	})
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Fatalf("ProbeSSE blocked for %s; it must return at --sse-hold, not at --timeout", elapsed)
	}
	if !res.Attempted {
		t.Fatal("the probe must be marked as attempted")
	}
	if res.Events != 0 {
		t.Fatalf("a silent stream must report 0 events, got %d", res.Events)
	}
	if !res.StreamOpen || !res.OK {
		t.Fatalf("a stream that stays open for the whole hold must count as alive: %+v", res)
	}
	if !strings.Contains(res.Note, "保活") {
		t.Fatalf("note = %q, want it to explain the keep-alive verdict", res.Note)
	}
}

func TestProbeSSEServerClosesStream(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/closed", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		fmt.Fprint(w, "data: one\n\n")
		if fl != nil {
			fl.Flush()
		}
	})
	_, port := newTestServer(t, mux)

	u, _ := url.Parse(fmt.Sprintf("https://127.0.0.1:%d/closed", port))
	res := ProbeSSE(context.Background(), SSEOptions{
		URL: u, Timeout: 5 * time.Second, HoldFor: 2 * time.Second,
		Insecure: true, Lang: i18n.LangZH,
	})
	if res.Events != 1 {
		t.Fatalf("events = %d, want 1", res.Events)
	}
	if !res.OK {
		t.Fatalf("a stream that delivered an event must count as usable: %+v", res)
	}
	if !strings.Contains(res.Note, "服务端关闭") {
		t.Fatalf("note = %q, want it to mention the server closing the stream", res.Note)
	}
}

// ------------------------------------------------------------ DNS TCP

// startFakeDNS brings up a UDP + TCP DNS pair on the same port. The UDP side
// answers with TC=1 (truncated); the TCP side answers with one A record.
func startFakeDNS(t *testing.T, truncated bool) (server string, tcpHits *int32) {
	t.Helper()
	tcpL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	port := tcpL.Addr().(*net.TCPAddr).Port
	udpConn, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		tcpL.Close()
		t.Skipf("cannot bind UDP on the TCP port: %v", err)
	}
	t.Cleanup(func() {
		_ = tcpL.Close()
		_ = udpConn.Close()
	})

	var hits int32
	tcpHits = &hits

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			resp := append([]byte(nil), query...)
			flags := binary.BigEndian.Uint16(resp[2:4]) | 0x8000 | 0x0080
			if truncated {
				flags |= 0x0200 // TC
			}
			binary.BigEndian.PutUint16(resp[2:4], flags)
			binary.BigEndian.PutUint16(resp[6:8], 0) // ANCOUNT
			_, _ = udpConn.WriteTo(resp, addr)
		}
	}()

	go func() {
		for {
			c, err := tcpL.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				query := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
				if _, err := io.ReadFull(c, query); err != nil {
					return
				}
				atomic.AddInt32(&hits, 1)

				resp := append([]byte(nil), query...)
				flags := binary.BigEndian.Uint16(resp[2:4]) | 0x8000 | 0x0080
				binary.BigEndian.PutUint16(resp[2:4], flags)
				binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT
				resp = append(resp, 0xc0, 0x0c)          // name pointer to the question
				resp = binary.BigEndian.AppendUint16(resp, TypeA)
				resp = binary.BigEndian.AppendUint16(resp, 1)
				resp = binary.BigEndian.AppendUint32(resp, 60)
				resp = binary.BigEndian.AppendUint16(resp, 4)
				resp = append(resp, 93, 184, 216, 34)

				framed := make([]byte, 2, len(resp)+2)
				binary.BigEndian.PutUint16(framed, uint16(len(resp)))
				framed = append(framed, resp...)
				_, _ = c.Write(framed)
			}()
		}
	}()

	return fmt.Sprintf("127.0.0.1:%d", port), tcpHits
}

func TestQueryUDPFallsBackToTCPWhenTruncated(t *testing.T) {
	server, tcpHits := startFakeDNS(t, true)

	ips, rcode, truncated, err := queryUDPWithTC(context.Background(), server, "example.com", TypeA, 2*time.Second)
	if err != nil {
		t.Fatalf("queryUDPWithTC: %v", err)
	}
	if !truncated {
		t.Fatal("the truncated flag must be reported")
	}
	if rcode != RcodeNoError {
		t.Fatalf("rcode = %d", rcode)
	}
	if len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("ips = %v, want the TCP answer 93.184.216.34", ips)
	}
	if got := atomic.LoadInt32(tcpHits); got != 1 {
		t.Fatalf("TCP fallback queries = %d, want exactly 1", got)
	}
}

func TestQueryUDPDoesNotUseTCPWhenNotTruncated(t *testing.T) {
	server, tcpHits := startFakeDNS(t, false)

	_, _, truncated, err := queryUDPWithTC(context.Background(), server, "example.com", TypeA, 2*time.Second)
	if err != nil {
		t.Fatalf("queryUDPWithTC: %v", err)
	}
	if truncated {
		t.Fatal("a complete UDP answer must not be reported as truncated")
	}
	if got := atomic.LoadInt32(tcpHits); got != 0 {
		t.Fatalf("TCP was used %d times for a non-truncated answer", got)
	}
}

func TestQueryUDPOnceKeepsItsSignature(t *testing.T) {
	server, _ := startFakeDNS(t, false)
	ips, rcode, err := queryUDPOnce(context.Background(), server, "example.com", TypeA, 2*time.Second)
	if err != nil {
		t.Fatalf("queryUDPOnce: %v", err)
	}
	if rcode != RcodeNoError {
		t.Fatalf("rcode = %d", rcode)
	}
	if len(ips) != 0 {
		t.Fatalf("ips = %v, want the empty UDP answer", ips)
	}
}
