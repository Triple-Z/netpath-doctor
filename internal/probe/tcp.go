package probe

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

// TCPOptions controls one TCP handshake probe.
type TCPOptions struct {
	Host    string
	Port    int
	IP      string // dial this literal address instead of resolving Host
	Timeout time.Duration
	Proxy   string // empty for a direct dial
}

// DialTCP performs one TCP handshake and reports how long it took.
//
// When Proxy is set the handshake is performed against the proxy (HTTP CONNECT
// or SOCKS5), which is what makes "direct vs env-proxy" comparison meaningful.
func DialTCP(ctx context.Context, opts TCPOptions) model.TCPResult {
	res := model.TCPResult{Mode: "direct"}
	if opts.Proxy != "" {
		res.Mode = "proxy"
		res.ViaProxy = opts.Proxy
		res.ProxyKind = netparse.ProxyKind(opts.Proxy)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	addrHost := opts.Host
	if opts.IP != "" {
		addrHost = opts.IP
		res.RemoteIP = opts.IP
	}
	addr := net.JoinHostPort(addrHost, strconv.Itoa(opts.Port))

	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		conn net.Conn
		err  error
	)
	if opts.Proxy == "" {
		d := net.Dialer{Timeout: timeout}
		conn, err = d.DialContext(cctx, "tcp", addr)
	} else {
		conn, err = dialViaProxy(cctx, opts.Proxy, opts.Host, opts.Port, timeout)
	}
	res.DurationMs = msSince(start)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res.OK = true
	if la, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		res.LocalAddr = la.String()
	}
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		res.RemoteAddr = ra.String()
		if res.RemoteIP == "" {
			res.RemoteIP = ra.IP.String()
		}
	}
	// A fake-IP destination means the SYN was answered by the local TUN stack,
	// not by the real remote server.
	res.LocalAgent = netparse.IsFakeIPString(res.RemoteIP)
	_ = conn.Close()
	return res
}

// dialViaProxy establishes a tunnel through an HTTP CONNECT or SOCKS5 proxy and
// returns the tunnelled connection.
func dialViaProxy(ctx context.Context, proxyURL, host string, port int, timeout time.Duration) (net.Conn, error) {
	phost, pport := netparse.ProxyHostPort(proxyURL)
	if phost == "" {
		return nil, fmt.Errorf("invalid proxy URL %q", proxyURL)
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(phost, strconv.Itoa(pport)))
	if err != nil {
		return nil, fmt.Errorf("proxy %s unreachable: %w", net.JoinHostPort(phost, strconv.Itoa(pport)), err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	switch netparse.ProxyKind(proxyURL) {
	case "socks5":
		if err := socks5Handshake(conn, host, port); err != nil {
			conn.Close()
			return nil, err
		}
	default:
		if err := httpConnectHandshake(conn, host, port); err != nil {
			conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func httpConnectHandshake(conn net.Conn, host string, port int) error {
	req := fmt.Sprintf("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Connection: keep-alive\r\n\r\n", host, port, host, port)
	if _, err := conn.Write([]byte(req)); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("proxy CONNECT returned %s", resp.Status)
	}
	return nil
}

func socks5Handshake(conn net.Conn, host string, port int) error {
	// greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if buf[0] != 0x05 {
		return errors.New("socks5: bad version")
	}
	if buf[1] != 0x00 {
		return fmt.Errorf("socks5: server requires auth method 0x%02x", buf[1])
	}
	// request: VER, CMD=CONNECT, RSV, ATYP=domain
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5: connect failed with reply 0x%02x", head[1])
	}
	switch head[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, make([]byte, 4+2)); err != nil {
			return err
		}
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, make([]byte, int(l[0])+2)); err != nil {
			return err
		}
	case 0x04:
		if _, err := io.ReadFull(conn, make([]byte, 16+2)); err != nil {
			return err
		}
	default:
		return fmt.Errorf("socks5: unknown address type 0x%02x", head[3])
	}
	return nil
}

// bannerPorts are the ports where a server speaks first. Reading the banner is
// the cheapest way to prove that the TCP handshake was answered by the real
// remote server and not by a local proxy that simply accepted the SYN.
var bannerPorts = map[int]string{
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	110:   "POP3",
	143:   "IMAP",
	465:   "SMTPS",
	587:   "SMTP-submission",
	993:   "IMAPS",
	995:   "POP3S",
	3306:  "MySQL",
	5432:  "PostgreSQL",
	6379:  "Redis",
	27017: "MongoDB",
}

// IsBannerPort reports whether a port is expected to send a banner first.
func IsBannerPort(port int) (string, bool) {
	name, ok := bannerPorts[port]
	return name, ok
}

// ReadBanner connects and waits for the server to speak first.
func ReadBanner(ctx context.Context, opts TCPOptions) model.BannerResult {
	res := model.BannerResult{Attempted: true}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	addrHost := opts.Host
	if opts.IP != "" {
		addrHost = opts.IP
	}
	addr := net.JoinHostPort(addrHost, strconv.Itoa(opts.Port))

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(cctx, "tcp", addr)
	if err != nil {
		res.Err = err.Error()
		res.DurationMs = msSince(start)
		return res
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	res.DurationMs = msSince(start)
	if n > 0 {
		res.OK = true
		res.Bytes = n
		res.Preview = sanitizeBanner(buf[:n])
		return res
	}
	if err == nil {
		err = io.EOF
	}
	res.Err = err.Error()
	return res
}

func sanitizeBanner(b []byte) string {
	s := strings.TrimSpace(string(b))
	var sb strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			sb.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			sb.WriteByte('.')
			continue
		}
		sb.WriteRune(r)
	}
	out := sb.String()
	if len(out) > 120 {
		out = out[:120] + "…"
	}
	return out
}

// wsGUID is the RFC 6455 handshake constant.
const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// WSOptions controls the WebSocket upgrade probe.
type WSOptions struct {
	Host     string
	Port     int
	Path     string
	TLS      bool
	SNI      string
	IP       string
	Timeout  time.Duration
	Proxy    string
	Insecure bool
}

// ProbeWS performs an RFC 6455 upgrade handshake and, on success, waits briefly
// for a server frame.
func ProbeWS(ctx context.Context, opts WSOptions) model.WSResult {
	res := model.WSResult{Attempted: true, Path: opts.Path}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	path := opts.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	// RFC 6455 upgrades over HTTP/1.1 only; offering h2 in ALPN would make the
	// server speak HTTP/2 while we write an HTTP/1.1 request.
	conn, err := dialRaw(cctx, opts.Host, opts.Port, opts.IP, opts.TLS, opts.SNI, opts.Proxy, timeout, opts.Insecure, []string{"http/1.1"})
	if err != nil {
		res.Err = err.Error()
		res.DurationMs = msSince(start)
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		res.Err = err.Error()
		return res
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	scheme := "ws"
	if opts.TLS {
		scheme = "wss"
	}
	_ = scheme
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n"+
			"User-Agent: netpath-doctor\r\n\r\n",
		path, hostHeader(opts.Host, opts.Port, opts.TLS), key)
	if _, err := conn.Write([]byte(req)); err != nil {
		res.Err = err.Error()
		return res
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		res.Err = err.Error()
		res.DurationMs = msSince(start)
		return res
	}
	defer resp.Body.Close()
	res.Status = resp.StatusCode
	res.DurationMs = msSince(start)

	if resp.StatusCode != http.StatusSwitchingProtocols {
		res.Note = fmt.Sprintf("server did not upgrade (HTTP %d)", resp.StatusCode)
		return res
	}
	want := wsAccept(key)
	got := resp.Header.Get("Sec-WebSocket-Accept")
	res.AcceptOK = got == want
	if !res.AcceptOK {
		res.Note = "Sec-WebSocket-Accept mismatch"
		return res
	}
	res.OK = true

	// Wait briefly for a server-initiated frame; many AI gateways send a hello
	// or a ping immediately after the upgrade.
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	frame, err := readWSFrame(br)
	if err == nil {
		res.FrameRead = true
		res.Note = "received " + frame
	} else {
		res.Note = "upgraded, no server frame within 1.5s"
	}
	return res
}

func wsAccept(key string) string {
	h := sha1Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func readWSFrame(r *bufio.Reader) (string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return "", err
	}
	opcode := head[0] & 0x0f
	masked := head[1]&0x80 != 0
	length := int(head[1] & 0x7f)
	switch length {
	case 126:
		ext := make([]byte, 2)
		if _, err := io.ReadFull(r, ext); err != nil {
			return "", err
		}
		length = int(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err := io.ReadFull(r, ext); err != nil {
			return "", err
		}
		length = int(binary.BigEndian.Uint64(ext))
	}
	if length > 64*1024 {
		return "", errors.New("frame too large")
	}
	if masked {
		if _, err := io.ReadFull(r, make([]byte, 4)); err != nil {
			return "", err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return "", err
	}
	return fmt.Sprintf("frame opcode=%d len=%d", opcode, length), nil
}

// SSEOptions controls the server-sent-events liveness probe.
type SSEOptions struct {
	URL      *url.URL
	Timeout  time.Duration
	HoldFor  time.Duration
	Proxy    string
	IP       string
	Insecure bool
}

// ProbeSSE issues a streaming GET and checks that the response really is an
// event stream that stays open.
func ProbeSSE(ctx context.Context, opts SSEOptions) model.SSEResult {
	res := model.SSEResult{Attempted: true, Path: opts.URL.Path}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	hold := opts.HoldFor
	if hold <= 0 {
		hold = 2 * time.Second
	}

	client := httpClient(HTTPClientOptions{
		Timeout:  timeout,
		Proxy:    opts.Proxy,
		ForceH2:  false,
		IP:       opts.IP,
		Insecure: opts.Insecure,
		NoProxy:  true,
	})

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, opts.URL.String(), nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "netpath-doctor")

	start := time.Now()
	resp, err := client.Do(req)
	res.DurationMs = msSince(start)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.Status = resp.StatusCode
	res.ContentType = resp.Header.Get("Content-Type")

	if resp.StatusCode >= 400 {
		res.Note = fmt.Sprintf("HTTP %d：链路已打通，但该路径不提供 SSE（通常是缺少鉴权或路径不对）", resp.StatusCode)
		return res
	}
	if !strings.Contains(strings.ToLower(res.ContentType), "text/event-stream") {
		res.Note = "响应不是 text/event-stream"
		return res
	}

	// Read for `hold`, counting complete events.
	deadline := time.Now().Add(hold)
	_ = time.Now()
	br := bufio.NewReader(resp.Body)
	var firstEvent time.Duration
	for time.Now().Before(deadline) {
		_ = setReadDeadlineIfPossible(resp.Body, time.Until(deadline))
		line, err := br.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				res.Note = "流被服务端关闭"
				break
			}
			break
		}
		if strings.HasPrefix(line, "data:") || strings.HasPrefix(line, "event:") {
			res.Events++
			if res.Events == 1 {
				firstEvent = time.Since(start)
				res.FirstEventMs = float64(firstEvent.Microseconds()) / 1000.0
			}
		}
	}
	res.AliveAfterMs = msSince(start)
	res.StreamOpen = res.Events > 0
	res.OK = res.StreamOpen
	if res.OK {
		res.Note = fmt.Sprintf("收到 %d 个事件，流在 %s 内保持打开", res.Events, hold)
	} else if res.Note == "" {
		res.Note = fmt.Sprintf("未在 %s 内收到任何事件", hold)
	}
	return res
}

// setReadDeadlineIfPossible is a no-op placeholder: net/http response bodies do
// not expose a deadline, so liveness is bounded by the request context instead.
func setReadDeadlineIfPossible(io.Reader, time.Duration) error { return nil }

func hostHeader(host string, port int, tlsEnabled bool) string {
	if (tlsEnabled && port == 443) || (!tlsEnabled && port == 80) {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
