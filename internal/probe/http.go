package probe

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

func sha1Sum(b []byte) [20]byte { return sha1.Sum(b) }

// parseProxyURL normalises a proxy URL for net/http.
func parseProxyURL(raw string) (*url.URL, error) {
	norm, err := netparse.NormalizeProxyURL(raw)
	if err != nil {
		return nil, err
	}
	return url.Parse(norm)
}

// dialRaw opens a TCP (optionally TLS) connection, optionally through a proxy
// and optionally to a pinned IP.
func dialRaw(ctx context.Context, host string, port int, ip string, useTLS bool, sni string, proxy string, timeout time.Duration, insecure bool, alpn []string, lang i18n.Lang) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var (
		conn net.Conn
		err  error
	)
	if proxy != "" {
		conn, err = dialViaProxy(ctx, proxy, host, port, timeout, lang, nil)
	} else {
		dialHost := host
		if ip != "" {
			dialHost = ip
		}
		d := net.Dialer{Timeout: timeout}
		conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(dialHost, strconv.Itoa(port)))
	}
	if err != nil {
		return nil, err
	}
	if !useTLS {
		return conn, nil
	}
	if sni == "" {
		sni = host
	}
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	tconn := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		NextProtos:         alpn,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	})
	if err := tconn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tconn, nil
}

// HTTPClientOptions controls the HTTP probe transport.
type HTTPClientOptions struct {
	Timeout  time.Duration
	Proxy    string
	ForceH2  bool
	IP       string
	Insecure bool
	NoProxy  bool
	NoHTTP2  bool
}

func httpClient(o HTTPClientOptions) *http.Client {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: o.Insecure,
	}
	switch {
	case o.NoHTTP2:
		tlsCfg.NextProtos = []string{"http/1.1"}
	case o.ForceH2:
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   !o.NoHTTP2,
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        2,
	}
	if o.IP != "" {
		ip := o.IP
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				port = "443"
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
		}
	} else {
		tr.DialContext = dialer.DialContext
	}
	if o.Proxy != "" {
		if u, err := parseProxyURL(o.Proxy); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	} else if o.NoProxy {
		tr.Proxy = nil
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout * 2,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// HTTPOptions controls one HTTP request probe.
type HTTPOptions struct {
	URL      string
	Label    string
	Mode     string
	Proxy    string
	IP       string
	Timeout  time.Duration
	ForceH2  bool
	NoHTTP2  bool
	Insecure bool
	Method   string
}

// ProbeHTTP issues one request and records protocol/status/timing.
func ProbeHTTP(ctx context.Context, o HTTPOptions) model.HTTPResult {
	res := model.HTTPResult{Label: o.Label, Mode: o.Mode, ViaProxy: o.Proxy}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	client := httpClient(HTTPClientOptions{
		Timeout:  timeout,
		Proxy:    o.Proxy,
		ForceH2:  o.ForceH2,
		NoHTTP2:  o.NoHTTP2,
		IP:       o.IP,
		Insecure: o.Insecure,
		NoProxy:  o.Proxy == "",
	})

	method := o.Method
	if method == "" {
		method = http.MethodGet
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, method, o.URL, nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "netpath-doctor")
	req.Header.Set("Accept", "*/*")

	start := time.Now()
	resp, err := client.Do(req)
	res.DurationMs = msSince(start)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()
	// Drain a little so the connection is usable and the timing is honest.
	buf := make([]byte, 4096)
	_, _ = resp.Body.Read(buf)

	res.OK = true
	res.Status = resp.StatusCode
	res.StatusText = http.StatusText(resp.StatusCode)
	res.Proto = resp.Proto
	res.Server = resp.Header.Get("Server")
	res.Headers = map[string]string{}
	for _, k := range []string{"Content-Type", "Alt-Svc", "Via", "X-Cache", "Cf-Ray", "Server-Timing"} {
		if v := resp.Header.Get(k); v != "" {
			res.Headers[k] = v
		}
	}
	return res
}

// TLSOptions controls the TLS handshake probe.
type TLSOptions struct {
	Host     string
	Port     int
	IP       string
	SNI      string
	Proxy    string
	Timeout  time.Duration
	Insecure bool
	// Lang selects the language of MITMReason. Empty means the default (en).
	Lang i18n.Lang
}

// mitmIssuerHints are substrings that identify a TLS-intercepting middlebox.
var mitmIssuerHints = []string{
	"mitmproxy", "charles", "fiddler", "proxyman", "burp", "wireshark",
	"zscaler", "netskope", "palo alto", "fortinet", "fortigate", "sophos",
	"check point", "bluecoat", "blue coat", "cisco umbrella", "forcepoint",
	"sangfor", "深信服", "奇安信", "天融信", "启明星辰", "绿盟",
	"clamav", "squid", "corporate", "enterprise proxy",
}

// ProbeTLS performs a TLS handshake and classifies the presented certificate.
func ProbeTLS(ctx context.Context, o TLSOptions) model.TLSResult {
	res := model.TLSResult{Attempted: true}
	lang := i18n.OrDefault(o.Lang)
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	sni := o.SNI
	if sni == "" {
		sni = o.Host
	}
	if net.ParseIP(sni) != nil {
		// An IP literal cannot be used as SNI for most servers.
		sni = ""
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	var (
		conn net.Conn
		err  error
	)
	dialHost := o.Host
	if o.IP != "" {
		dialHost = o.IP
	}
	if o.Proxy != "" {
		conn, err = dialViaProxy(cctx, o.Proxy, o.Host, o.Port, timeout, o.Lang, nil)
	} else {
		d := net.Dialer{Timeout: timeout}
		conn, err = d.DialContext(cctx, "tcp", net.JoinHostPort(dialHost, strconv.Itoa(o.Port)))
	}
	if err != nil {
		res.Err = err.Error()
		res.DurationMs = msSince(start)
		return res
	}
	defer conn.Close()

	tconn := tls.Client(conn, &tls.Config{
		ServerName:         sni,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // we verify manually below so we can report *why*
	})
	if err := tconn.HandshakeContext(cctx); err != nil {
		res.Err = err.Error()
		res.DurationMs = msSince(start)
		return res
	}
	res.DurationMs = msSince(start)
	res.OK = true

	st := tconn.ConnectionState()
	res.Version = tlsVersionName(st.Version)
	res.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	res.ALPN = st.NegotiatedProtocol
	res.ChainLen = len(st.PeerCertificates)

	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		res.LeafSubject = certName(leaf.Subject.String())
		res.LeafIssuer = certName(leaf.Issuer.String())
		res.LeafNotAfter = leaf.NotAfter.UTC().Format("2006-01-02")
		res.SelfSigned = leaf.Subject.String() == leaf.Issuer.String()

		// Verify against the system trust store, and report the exact reason.
		inter := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		verifyName := o.Host
		if net.ParseIP(verifyName) != nil {
			verifyName = ""
		}
		_, verr := leaf.Verify(x509.VerifyOptions{
			Intermediates: inter,
			DNSName:       verifyName,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if verr == nil {
			res.Verified = true
		} else {
			res.VerifyErr = verr.Error()
		}

		issuerLower := strings.ToLower(leaf.Issuer.String() + " " + leaf.Subject.String())
		for _, hint := range mitmIssuerHints {
			if strings.Contains(issuerLower, hint) {
				res.MITMSuspect = true
				res.MITMReason = i18n.T(lang, i18n.MsgProbeTLSMITMIssuer, i18n.Vars{"hint": hint})
				break
			}
		}
		if !res.MITMSuspect && res.SelfSigned {
			res.MITMSuspect = true
			res.MITMReason = i18n.T(lang, i18n.MsgProbeTLSMITMSelfSign)
		}
		if !res.MITMSuspect && !res.Verified {
			var uae x509.UnknownAuthorityError
			if errors.As(verr, &uae) {
				res.MITMSuspect = true
				res.MITMReason = i18n.T(lang, i18n.MsgProbeTLSMITMUnknownCA)
			}
		}
	}
	return res
}

func certName(s string) string {
	parts := strings.Split(s, ",")
	for i, p := range parts {
		parts[i] = strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return "0x" + strconv.FormatUint(uint64(v), 16)
	}
}
