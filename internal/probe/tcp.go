package probe

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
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
	"syscall"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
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
	// Lang selects the language of the natural-language fields the TCP-layer
	// probes produce. Empty means the default (en).
	Lang i18n.Lang
	// Control is called for every socket right before it connects, as in
	// net.Dialer. Nil, the default, changes nothing.
	Control func(network, address string, c syscall.RawConn) error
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
		d := net.Dialer{Timeout: timeout, Control: opts.Control}
		conn, err = d.DialContext(cctx, "tcp", addr)
	} else {
		conn, err = dialViaProxy(cctx, opts.Proxy, opts.Host, opts.Port, timeout, opts.Lang, opts.Control)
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
	recordTCPInfo(&res, conn)
	_ = conn.Close()
	return res
}

// recordTCPInfo stores the kernel's view of the probe socket (RTT and
// retransmissions) while the connection is still open, because TCP_INFO is
// gone the moment the descriptor is closed.
//
// Nothing is recorded when the platform cannot answer, so an unavailable
// measurement is omitted rather than reported as a misleading 0. An RTT of 0
// means the kernel has no sample yet and is omitted for the same reason,
// while a measured 0 retransmissions is a real value and is kept.
func recordTCPInfo(res *model.TCPResult, conn net.Conn) {
	rttUs, retrans, ok := tcpInfo(conn)
	if !ok {
		return
	}
	scope := model.RTTScopeTarget
	if res.Mode == "proxy" {
		scope = model.RTTScopeProxy
	}
	retransmits := int(retrans)
	res.Retransmits = &retransmits
	res.RTTScope = scope
	if rttUs > 0 {
		ms := float64(rttUs) / 1000.0
		res.RTTMs = &ms
	}
}

// dialViaProxy establishes a tunnel through an HTTP CONNECT or SOCKS5 proxy and
// returns the tunnelled connection.
func dialViaProxy(ctx context.Context, proxyURL, host string, port int, timeout time.Duration, lang i18n.Lang, control func(string, string, syscall.RawConn) error) (net.Conn, error) {
	phost, pport := netparse.ProxyHostPort(proxyURL)
	if phost == "" {
		return nil, fmt.Errorf("invalid proxy URL %q", proxyURL)
	}
	d := net.Dialer{Timeout: timeout, Control: control}
	proxyAddr := net.JoinHostPort(phost, strconv.Itoa(pport))
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("proxy %s unreachable: %w", proxyAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// An `https://` proxy speaks TLS on the proxy hop itself: the CONNECT (or
	// SOCKS5) exchange happens *inside* the TLS session, not on the raw socket.
	if strings.EqualFold(proxyScheme(proxyURL), "https") {
		// ServerName doubles as the verification target; an IP literal is
		// accepted here (no SNI extension is sent for it) and is what lets the
		// proxy certificate be checked against an IP SAN.
		tconn := tls.Client(conn, &tls.Config{
			ServerName: phost,
			MinVersion: tls.VersionTLS12,
		})
		if err := tconn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, fmt.Errorf("proxy %s TLS handshake failed: %w", proxyAddr, err)
		}
		conn = tconn
	}

	user, pass := proxyCredentials(proxyURL)

	switch netparse.ProxyKind(proxyURL) {
	case "socks5":
		if err := socks5Handshake(conn, user, pass, host, port); err != nil {
			conn.Close()
			return nil, err
		}
	default:
		if err := httpConnectHandshake(conn, user, pass, host, port, lang); err != nil {
			conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// proxyScheme returns the lowercase scheme of a proxy URL, defaulting to http
// for the bare `host:port` shorthand.
func proxyScheme(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		return "http"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme)
}

// proxyCredentials extracts the optional `user:password` userinfo of a proxy
// URL. Both halves are empty when the proxy needs no authentication.
func proxyCredentials(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return "", ""
	}
	pass, _ := u.User.Password()
	return u.User.Username(), pass
}

func httpConnectHandshake(conn net.Conn, user, pass, host string, port int, lang i18n.Lang) error {
	target := netparse.JoinHostPort(host, port)
	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n", target, target)
	if user != "" || pass != "" {
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", token)
	}
	sb.WriteString("\r\n")
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusProxyAuthRequired {
			return fmt.Errorf("%s", i18n.T(lang, i18n.MsgProbeProxyAuth, i18n.Vars{"status": resp.Status}))
		}
		return fmt.Errorf("proxy CONNECT returned %s", resp.Status)
	}
	return nil
}

func socks5Handshake(conn net.Conn, user, pass, host string, port int) error {
	// greeting: VER=5, NMETHODS, METHODS. Offer RFC 1929 user/password (0x02)
	// alongside "no authentication" (0x00) when credentials are configured, so
	// a proxy that does not need auth still accepts us.
	methods := []byte{0x00}
	if user != "" || pass != "" {
		methods = []byte{0x02, 0x00}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if buf[0] != 0x05 {
		return errors.New("socks5: bad version")
	}
	switch buf[1] {
	case 0x00:
		// no authentication required
	case 0x02:
		if err := socks5UserPassAuth(conn, user, pass); err != nil {
			return err
		}
	case 0xff:
		return errors.New("socks5: server rejected every offered authentication method")
	default:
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

// socks5UserPassAuth performs the RFC 1929 username/password sub-negotiation.
func socks5UserPassAuth(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return errors.New("socks5: username or password longer than 255 bytes")
	}
	req := []byte{0x01, byte(len(user))}
	req = append(req, user...)
	req = append(req, byte(len(pass)))
	req = append(req, pass...)
	if _, err := conn.Write(req); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x01 {
		return fmt.Errorf("socks5: bad auth version 0x%02x", resp[0])
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5: username/password authentication failed (status 0x%02x)", resp[1])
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
	// Lang selects the language of WSResult.Note. Empty means the default (en).
	Lang i18n.Lang
}

// ProbeWS performs an RFC 6455 upgrade handshake and, on success, waits briefly
// for a server frame.
func ProbeWS(ctx context.Context, opts WSOptions) model.WSResult {
	res := model.WSResult{Attempted: true, Path: opts.Path}
	lang := i18n.OrDefault(opts.Lang)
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
	conn, err := dialRaw(cctx, opts.Host, opts.Port, opts.IP, opts.TLS, opts.SNI, opts.Proxy, timeout, opts.Insecure, []string{"http/1.1"}, lang)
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
		res.Note = i18n.T(lang, i18n.MsgProbeWSNoUpgrade, i18n.Vars{"status": resp.StatusCode})
		return res
	}
	want := wsAccept(key)
	got := resp.Header.Get("Sec-WebSocket-Accept")
	res.AcceptOK = got == want
	if !res.AcceptOK {
		res.Note = i18n.T(lang, i18n.MsgProbeWSAcceptMismatch)
		return res
	}
	res.OK = true

	// Wait briefly for a server-initiated frame; many AI gateways send a hello
	// or a ping immediately after the upgrade.
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	frame, err := readWSFrame(br)
	if err == nil {
		res.FrameRead = true
		res.Note = i18n.T(lang, i18n.MsgProbeWSFrame, i18n.Vars{"frame": frame})
	} else {
		res.Note = i18n.T(lang, i18n.MsgProbeWSNoFrame)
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
	// Lang selects the language of SSEResult.Note. Empty means the default (en).
	Lang i18n.Lang
}

// ProbeSSE issues a streaming GET and checks that the response really is an
// event stream that stays open.
func ProbeSSE(ctx context.Context, opts SSEOptions) model.SSEResult {
	res := model.SSEResult{Attempted: true, Path: opts.URL.Path}
	lang := i18n.OrDefault(opts.Lang)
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
		res.Note = i18n.T(lang, i18n.MsgProbeSSEHTTP4xx, i18n.Vars{"status": resp.StatusCode})
		return res
	}
	if !strings.Contains(strings.ToLower(res.ContentType), "text/event-stream") {
		res.Note = i18n.T(lang, i18n.MsgProbeSSENotStream)
		return res
	}

	// Read for `hold`, counting complete events.
	//
	// net/http response bodies expose no read deadline, so a silent stream used
	// to park `br.ReadString` until the whole request context expired
	// (`--timeout`, 8s) instead of the much shorter `--sse-hold`. The reader
	// therefore runs in its own goroutine and the hold window is enforced by a
	// timer; closing the body unblocks the reader so nothing leaks.
	type sseLine struct {
		line string
		err  error
	}
	lines := make(chan sseLine)
	done := make(chan struct{})
	go func() {
		defer close(lines)
		br := bufio.NewReader(resp.Body)
		for {
			line, err := br.ReadString('\n')
			select {
			case lines <- sseLine{line: line, err: err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	defer close(done)

	timer := time.NewTimer(hold)
	defer timer.Stop()

	streamAlive := true
	var firstEvent time.Duration
readLoop:
	for {
		select {
		case <-timer.C:
			// The hold window elapsed while the stream was still open: that is
			// exactly the keep-alive property we are probing for.
			break readLoop
		case l, ok := <-lines:
			if !ok {
				streamAlive = false
				break readLoop
			}
			if l.err != nil {
				streamAlive = false
				if errors.Is(l.err, io.EOF) {
					res.Note = i18n.T(lang, i18n.MsgProbeSSEClosed)
				} else if !isBenignStreamErr(l.err) {
					res.Note = i18n.T(lang, i18n.MsgProbeSSEReadFail, i18n.Vars{"err": l.err.Error()})
				}
				break readLoop
			}
			if strings.HasPrefix(l.line, "data:") || strings.HasPrefix(l.line, "event:") {
				res.Events++
				if res.Events == 1 {
					firstEvent = time.Since(start)
					res.FirstEventMs = float64(firstEvent.Microseconds()) / 1000.0
				}
			}
		}
	}
	// Unblock the reader goroutine before returning.
	_ = resp.Body.Close()
	res.AliveAfterMs = msSince(start)
	res.StreamOpen = streamAlive || res.Events > 0
	res.OK = res.StreamOpen
	switch {
	case res.Events > 0 && !streamAlive:
		res.Note = i18n.T(lang, i18n.MsgProbeSSEEventsClosed, i18n.Vars{"events": res.Events, "hold": hold.String()})
	case res.Events > 0:
		res.Note = i18n.T(lang, i18n.MsgProbeSSEEventsOpen, i18n.Vars{"events": res.Events, "hold": hold.String()})
	case res.StreamOpen:
		res.Note = i18n.T(lang, i18n.MsgProbeSSENoEventsOpen, i18n.Vars{"hold": hold.String()})
	case res.Note == "":
		res.Note = i18n.T(lang, i18n.MsgProbeSSENoEvents, i18n.Vars{"hold": hold.String()})
	}
	return res
}

// isBenignStreamErr reports whether a read error is just us closing the body
// (or the request context ending) rather than a server-side failure.
func isBenignStreamErr(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, http.ErrBodyReadAfterClose) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "closed") || strings.Contains(msg, "context canceled")
}

func hostHeader(host string, port int, tlsEnabled bool) string {
	if (tlsEnabled && port == 443) || (!tlsEnabled && port == 80) {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
