package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

// cjkRe matches a Han ideograph; an English report must never contain one.
var cjkRe = regexp.MustCompile("[\u4e00-\u9fff]")

// ---------------------------------------------------------------- pure bits

func TestClassifyFakeIP(t *testing.T) {
	tests := []struct {
		ips  []string
		want bool
	}{
		{nil, false},
		{[]string{"8.8.8.8"}, false},
		{[]string{"198.18.0.152"}, true},
		{[]string{"8.8.8.8", "198.19.0.1"}, true},
		{[]string{"100.64.10.20"}, false}, // Tailscale CGNAT is not fake-ip
		{[]string{"not-an-ip"}, false},
	}
	for _, tc := range tests {
		got, reason := classifyFakeIP(tc.ips)
		if got != tc.want {
			t.Errorf("classifyFakeIP(%v) = %v, want %v", tc.ips, got, tc.want)
		}
		if got && reason == "" {
			t.Errorf("classifyFakeIP(%v) must explain itself", tc.ips)
		}
	}
}

func TestDetectHijack(t *testing.T) {
	tests := []struct {
		name    string
		res     model.DNSResult
		want    bool
		wantSub string
	}{
		{
			name: "no system answer",
			res:  model.DNSResult{},
			want: false,
		},
		{
			name: "fake-ip with reference",
			res: model.DNSResult{
				SystemIPs:    []string{"198.18.0.152"},
				ReferenceIPs: []string{"1.2.3.4"},
				ReferenceVia: "doh:cloudflare-dns.com",
			},
			want:    true,
			wantSub: "doh:cloudflare-dns.com",
		},
		{
			name: "fake-ip without reference",
			res: model.DNSResult{
				SystemIPs: []string{"198.18.0.152"},
			},
			want:    true,
			wantSub: "fake-IP",
		},
		{
			name: "matching public answers",
			res: model.DNSResult{
				SystemIPs:    []string{"1.2.3.4"},
				ReferenceIPs: []string{"1.2.3.4"},
				ReferenceVia: "doh:dns.google",
			},
			want: false,
		},
		{
			name: "different public answers",
			res: model.DNSResult{
				SystemIPs:    []string{"1.2.3.4"},
				ReferenceIPs: []string{"public-ip-xplxcgbn"},
				ReferenceVia: "doh:dns.google",
			},
			want:    false,
			wantSub: "CDN",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := detectHijack(tc.res, i18n.LangEN)
			if got != tc.want {
				t.Fatalf("detectHijack = %v (%s), want %v", got, reason, tc.want)
			}
			if tc.wantSub != "" && !strings.Contains(reason, tc.wantSub) {
				t.Fatalf("reason %q must mention %q", reason, tc.wantSub)
			}
		})
	}
}

func TestRunDNSSkipsIPLiteral(t *testing.T) {
	res := RunDNS(context.Background(), DNSOptions{Host: "198.18.0.152"}, nil)
	if !res.Skipped {
		t.Fatal("an IP literal must skip DNS")
	}
	if len(res.SystemIPs) != 1 || res.SystemIPs[0] != "198.18.0.152" {
		t.Fatalf("SystemIPs = %v", res.SystemIPs)
	}
	if res.FakeIP {
		t.Fatal("the fake-ip verdict must not be set when DNS was skipped")
	}
}

func TestIsBannerPort(t *testing.T) {
	for _, p := range []int{21, 22, 25, 3306, 6379} {
		if name, ok := IsBannerPort(p); !ok || name == "" {
			t.Errorf("port %d should be a banner port", p)
		}
	}
	for _, p := range []int{80, 443, 8443, 0} {
		if _, ok := IsBannerPort(p); ok {
			t.Errorf("port %d should not be a banner port", p)
		}
	}
}

func TestSanitizeBanner(t *testing.T) {
	got := sanitizeBanner([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("control characters leaked: %q", got)
	}
	if !strings.Contains(got, "SSH-2.0-OpenSSH_9.0") {
		t.Fatalf("banner content lost: %q", got)
	}
	long := sanitizeBanner([]byte(strings.Repeat("a", 500)))
	if len([]rune(long)) > 130 {
		t.Fatalf("long banner not truncated: %d runes", len([]rune(long)))
	}
}

func TestHostHeader(t *testing.T) {
	tests := []struct {
		host string
		port int
		tls  bool
		want string
	}{
		{"example.com", 443, true, "example.com"},
		{"example.com", 80, false, "example.com"},
		{"example.com", 8443, true, "example.com:8443"},
		{"example.com", 22, false, "example.com:22"},
	}
	for _, tc := range tests {
		if got := hostHeader(tc.host, tc.port, tc.tls); got != tc.want {
			t.Errorf("hostHeader(%q,%d,%v) = %q, want %q", tc.host, tc.port, tc.tls, got, tc.want)
		}
	}
}

func TestWSAcceptMatchesRFC6455(t *testing.T) {
	// The example from RFC 6455 section 1.3.
	got := wsAccept("dGhlIHNhbXBsZSBub25jZQ==")
	want := "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got != want {
		t.Fatalf("wsAccept = %q, want %q", got, want)
	}
}

// ------------------------------------------------------------- local server

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func TestDialTCPAndBanner(t *testing.T) {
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
				_, _ = c.Write([]byte("SSH-2.0-netpath-doctor-test\r\n"))
				time.Sleep(50 * time.Millisecond)
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
	if !res.OK {
		t.Fatalf("DialTCP failed: %s", res.Err)
	}
	if res.Mode != "direct" {
		t.Fatalf("Mode = %q", res.Mode)
	}
	if res.LocalAgent {
		t.Fatal("a loopback target must not be reported as answered by a local agent")
	}

	b := ReadBanner(context.Background(), TCPOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
	if !b.Attempted || !b.OK {
		t.Fatalf("ReadBanner = %+v", b)
	}
	if !strings.Contains(b.Preview, "SSH-2.0") {
		t.Fatalf("banner preview = %q", b.Preview)
	}
	if b.Bytes == 0 {
		t.Fatal("banner byte count must be recorded")
	}
}

// TestReadBannerSwallowed reproduces the classic "TCP accepted, then silence"
// failure that a fake-IP TUN produces for non-HTTP ports.
func TestReadBannerSwallowed(t *testing.T) {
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
				time.Sleep(3 * time.Second) // accept, then say nothing
			}()
		}
	}()

	b := ReadBanner(context.Background(), TCPOptions{Host: "127.0.0.1", Port: port, Timeout: 300 * time.Millisecond})
	if b.OK {
		t.Fatal("a silent server must not report a successful banner")
	}
	if b.Err == "" {
		t.Fatal("the timeout must be recorded")
	}
}

func TestDialTCPConnectionRefused(t *testing.T) {
	port := freePort(t)
	res := DialTCP(context.Background(), TCPOptions{Host: "127.0.0.1", Port: port, Timeout: time.Second})
	if res.OK {
		t.Fatal("connecting to a closed port must fail")
	}
	if res.Err == "" {
		t.Fatal("the error must be recorded")
	}
}

func TestDialTCPViaDeadHTTPProxy(t *testing.T) {
	port := freePort(t)
	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 443, Timeout: time.Second,
		Proxy: fmt.Sprintf("http://127.0.0.1:%d", port),
	})
	if res.OK {
		t.Fatal("a dead proxy must fail the probe")
	}
	if res.Mode != "proxy" || res.ProxyKind != "http-connect" {
		t.Fatalf("mode/kind = %q/%q", res.Mode, res.ProxyKind)
	}
	if !strings.Contains(res.Err, "unreachable") {
		t.Fatalf("err = %q, want it to mention the proxy being unreachable", res.Err)
	}
}

func TestHTTPConnectHandshakeRejectsNon200(t *testing.T) {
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
				_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 443, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("http://127.0.0.1:%d", port),
	})
	if res.OK {
		t.Fatal("a 403 CONNECT response must fail the probe")
	}
	if !strings.Contains(res.Err, "403") {
		t.Fatalf("err = %q, want it to mention 403", res.Err)
	}
}

func TestSocks5Handshake(t *testing.T) {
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
				// greeting
				buf := make([]byte, 3)
				if _, err := readFull(c, buf); err != nil {
					return
				}
				if buf[0] != 0x05 {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00})
				// request header: VER CMD RSV ATYP LEN
				head := make([]byte, 5)
				if _, err := readFull(c, head); err != nil {
					return
				}
				host := make([]byte, int(head[4]))
				if _, err := readFull(c, host); err != nil {
					return
				}
				ports := make([]byte, 2)
				if _, err := readFull(c, ports); err != nil {
					return
				}
				// reply: success, IPv4 bound address
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00})
				_, _ = c.Write([]byte("SSH-2.0-through-socks\r\n"))
				time.Sleep(50 * time.Millisecond)
			}()
		}
	}()

	res := DialTCP(context.Background(), TCPOptions{
		Host: "example.com", Port: 22, Timeout: 2 * time.Second,
		Proxy: fmt.Sprintf("socks5://127.0.0.1:%d", port),
	})
	if !res.OK {
		t.Fatalf("socks5 dial failed: %s", res.Err)
	}
	if res.ProxyKind != "socks5" {
		t.Fatalf("ProxyKind = %q", res.ProxyKind)
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// ----------------------------------------------------------------- HTTP/TLS

func newTestServer(t *testing.T, h http.Handler) (*httptest.Server, int) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return srv, p
}

func TestProbeTLSAndHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "netpath-doctor-test")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	srv, port := newTestServer(t, mux)
	_ = srv

	tlsRes := ProbeTLS(context.Background(), TLSOptions{
		Host: "127.0.0.1", Port: port, Timeout: 3 * time.Second, Insecure: true,
	})
	if !tlsRes.Attempted || !tlsRes.OK {
		t.Fatalf("ProbeTLS = %+v", tlsRes)
	}
	if tlsRes.ChainLen == 0 {
		t.Fatal("ChainLen must be recorded")
	}
	if tlsRes.LeafSubject == "" || tlsRes.LeafIssuer == "" {
		t.Fatalf("certificate fields missing: %+v", tlsRes)
	}
	if tlsRes.Version == "" || tlsRes.CipherSuite == "" {
		t.Fatalf("protocol fields missing: %+v", tlsRes)
	}
	// httptest uses a self-signed certificate, so it must be flagged.
	if !tlsRes.SelfSigned {
		t.Fatalf("httptest cert should be self-signed: %+v", tlsRes)
	}

	h := ProbeHTTP(context.Background(), HTTPOptions{
		URL: fmt.Sprintf("https://127.0.0.1:%d/", port), Label: "h1-direct",
		Mode: "direct", NoHTTP2: true, Timeout: 3 * time.Second, Insecure: true,
	})
	if !h.OK {
		t.Fatalf("ProbeHTTP failed: %s", h.Err)
	}
	if h.Status != 200 {
		t.Fatalf("status = %d", h.Status)
	}
	if h.Proto != "HTTP/1.1" {
		t.Fatalf("proto = %q, want HTTP/1.1", h.Proto)
	}
	if h.Server != "netpath-doctor-test" {
		t.Fatalf("server header = %q", h.Server)
	}

	h2 := ProbeHTTP(context.Background(), HTTPOptions{
		URL: fmt.Sprintf("https://127.0.0.1:%d/", port), Label: "h2-direct",
		Mode: "direct", ForceH2: true, Timeout: 3 * time.Second, Insecure: true,
	})
	if !h2.OK {
		t.Fatalf("h2 probe failed: %s", h2.Err)
	}
	if h2.Proto != "HTTP/2.0" {
		t.Fatalf("proto = %q, want HTTP/2.0", h2.Proto)
	}
}

func TestProbeHTTPNotFound(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/nope", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusNotFound)
	})
	_, port := newTestServer(t, mux)
	h := ProbeHTTP(context.Background(), HTTPOptions{
		URL: fmt.Sprintf("https://127.0.0.1:%d/nope", port), Label: "h1-direct",
		Mode: "direct", NoHTTP2: true, Timeout: 3 * time.Second, Insecure: true,
	})
	if !h.OK || h.Status != 404 {
		t.Fatalf("ProbeHTTP = %+v", h)
	}
}

func TestProbeHTTPUnreachable(t *testing.T) {
	port := freePort(t)
	h := ProbeHTTP(context.Background(), HTTPOptions{
		URL: fmt.Sprintf("http://127.0.0.1:%d/", port), Label: "h1-direct",
		Mode: "direct", Timeout: time.Second,
	})
	if h.OK {
		t.Fatal("an unreachable URL must fail")
	}
	if h.Err == "" {
		t.Fatal("the error must be recorded")
	}
}

func TestProbeTLSHandshakeFailure(t *testing.T) {
	// A plain HTTP server on a port we probe with TLS must fail the handshake.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	res := ProbeTLS(context.Background(), TLSOptions{
		Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second, Insecure: true,
	})
	if res.OK {
		t.Fatal("a plaintext server must not complete a TLS handshake")
	}
	if res.Err == "" {
		t.Fatal("the error must be recorded")
	}
}

// ------------------------------------------------------------- WS and SSE

func wsEchoHandler(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "upgrade required", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	accept := wsAccept(r.Header.Get("Sec-WebSocket-Key"))
	_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n")
	_ = buf.Flush()
	payload := []byte("hi")
	_, _ = conn.Write(append([]byte{0x81, byte(len(payload))}, payload...))
	time.Sleep(300 * time.Millisecond)
}

func TestProbeWS(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", wsEchoHandler)
	mux.HandleFunc("/no", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	})
	_, port := newTestServer(t, mux)

	res := ProbeWS(context.Background(), WSOptions{
		Host: "127.0.0.1", Port: port, Path: "/ws", TLS: true, Timeout: 3 * time.Second, Insecure: true,
	})
	if !res.Attempted || !res.OK {
		t.Fatalf("ProbeWS = %+v", res)
	}
	if res.Status != 101 {
		t.Fatalf("status = %d", res.Status)
	}
	if !res.AcceptOK {
		t.Fatal("Sec-WebSocket-Accept must validate")
	}
	if !res.FrameRead {
		t.Fatalf("expected a server frame, note=%q", res.Note)
	}

	notOffered := ProbeWS(context.Background(), WSOptions{
		Host: "127.0.0.1", Port: port, Path: "/no", TLS: true, Timeout: 3 * time.Second, Insecure: true,
	})
	if notOffered.OK {
		t.Fatal("a 404 path must not report a successful upgrade")
	}
	if notOffered.Status != 404 {
		t.Fatalf("status = %d", notOffered.Status)
	}
	if notOffered.Note == "" {
		t.Fatal("a note must explain the outcome")
	}
}

func TestProbeWSUnreachable(t *testing.T) {
	port := freePort(t)
	res := ProbeWS(context.Background(), WSOptions{
		Host: "127.0.0.1", Port: port, Path: "/", TLS: false, Timeout: time.Second,
	})
	if res.OK {
		t.Fatal("an unreachable endpoint must not upgrade")
	}
	if res.Err == "" {
		t.Fatal("the error must be recorded")
	}
}

func TestProbeSSE(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 20; i++ {
			fmt.Fprintf(w, "data: tick %d\n\n", i)
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(40 * time.Millisecond)
		}
	})
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	_, port := newTestServer(t, mux)

	u, _ := url.Parse(fmt.Sprintf("https://127.0.0.1:%d/events", port))
	res := ProbeSSE(context.Background(), SSEOptions{
		URL: u, Timeout: 5 * time.Second, HoldFor: 500 * time.Millisecond, Insecure: true,
	})
	if !res.Attempted || !res.OK {
		t.Fatalf("ProbeSSE = %+v", res)
	}
	if res.Events == 0 {
		t.Fatal("expected at least one event")
	}
	if !res.StreamOpen {
		t.Fatal("the stream must be reported as open")
	}
	if res.FirstEventMs <= 0 {
		t.Fatalf("FirstEventMs = %v", res.FirstEventMs)
	}
	if !strings.Contains(res.ContentType, "text/event-stream") {
		t.Fatalf("ContentType = %q", res.ContentType)
	}

	notStream, _ := url.Parse(fmt.Sprintf("https://127.0.0.1:%d/plain", port))
	plain := ProbeSSE(context.Background(), SSEOptions{
		URL: notStream, Timeout: 3 * time.Second, HoldFor: 200 * time.Millisecond, Insecure: true,
	})
	if plain.OK {
		t.Fatal("a JSON response must not count as an event stream")
	}

	authURL, _ := url.Parse(fmt.Sprintf("https://127.0.0.1:%d/auth", port))
	auth := ProbeSSE(context.Background(), SSEOptions{
		URL: authURL, Timeout: 3 * time.Second, HoldFor: 200 * time.Millisecond,
		Insecure: true, Lang: i18n.LangZH,
	})
	if auth.OK {
		t.Fatal("a 401 must not count as a live stream")
	}
	if auth.Status != 401 {
		t.Fatalf("status = %d", auth.Status)
	}
	if !strings.Contains(auth.Note, "链路已打通") {
		t.Fatalf("note = %q, want it to explain the link is up", auth.Note)
	}
}

func TestDoHClientPinsDialAddress(t *testing.T) {
	// The DoH transport must dial the literal IP, never the (possibly
	// hijacked) hostname.
	ep := DoHEndpoint{Name: "example", URL: "https://example/dns-query", DialIP: "public-ip-tzrbwxxr", SNI: "example"}
	client := dohHTTPClient(ep, time.Second)
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T", client.Transport)
	}
	if tr.TLSClientConfig.ServerName != "example" {
		t.Fatalf("SNI = %q", tr.TLSClientConfig.ServerName)
	}
	if tr.Proxy != nil {
		t.Fatal("the DoH client must not honour environment proxies")
	}
	if tr.DialContext == nil {
		t.Fatal("DialContext must be pinned")
	}
}

func TestDefaultDoHEndpoints(t *testing.T) {
	if len(DefaultDoHEndpoints) == 0 {
		t.Fatal("there must be at least one reference resolver")
	}
	for _, ep := range DefaultDoHEndpoints {
		if ep.DialIP == "" || net.ParseIP(ep.DialIP) == nil {
			t.Errorf("endpoint %q must pin a literal IP, got %q", ep.Name, ep.DialIP)
		}
		if ep.SNI == "" {
			t.Errorf("endpoint %q must carry an SNI", ep.Name)
		}
		if !strings.HasPrefix(ep.URL, "https://") {
			t.Errorf("endpoint %q must be https, got %q", ep.Name, ep.URL)
		}
	}
}

func TestParseProxyURL(t *testing.T) {
	u, err := parseProxyURL("127.0.0.1:7890")
	if err != nil {
		t.Fatalf("parseProxyURL: %v", err)
	}
	if u.Scheme != "http" || u.Host != "127.0.0.1:7890" {
		t.Fatalf("u = %v", u)
	}
	if _, err := parseProxyURL("http://"); err == nil {
		t.Fatal("a host-less proxy URL must be rejected")
	}
	if got := netparse.ProxyKind("socks5://x:1"); got != "socks5" {
		t.Fatalf("ProxyKind = %q", got)
	}
}

var _ = tls.VersionTLS13
