package probe

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

// DoHEndpoint describes one authenticated DNS-over-HTTPS reference resolver.
//
// The dial address is pinned to a literal IP on purpose: when the host is
// behind a fake-IP TUN, resolving the DoH hostname would itself return a fake
// address, and the reference answer would be worthless.
type DoHEndpoint struct {
	Name   string
	URL    string
	DialIP string
	SNI    string
}

// DefaultDoHEndpoints are the reference resolvers used to establish what the
// "real" answer is.
var DefaultDoHEndpoints = []DoHEndpoint{
	{Name: "cloudflare-dns.com", URL: "https://1.1.1.1/dns-query", DialIP: "1.1.1.1", SNI: "cloudflare-dns.com"},
	{Name: "dns.google", URL: "https://8.8.8.8/dns-query", DialIP: "8.8.8.8", SNI: "dns.google"},
	{Name: "dns.quad9.net", URL: "https://9.9.9.9/dns-query", DialIP: "9.9.9.9", SNI: "dns.quad9.net"},
}

// DNSOptions controls the DNS probing stage.
type DNSOptions struct {
	Host        string
	Nameservers []string
	Timeout     time.Duration
	DoH         []DoHEndpoint
	EnableUDP   bool
	EnableDoH   bool
	// Lang selects the language of the natural-language explanation fields
	// (SkippedReason, HijackReason). An empty value means the default (en).
	Lang i18n.Lang
}

// lang normalises the option language, defaulting to English.
func (o DNSOptions) lang() i18n.Lang { return i18n.OrDefault(o.Lang) }

// SystemResolver is the platform hook for "what would an ordinary app get".
type SystemResolver func(ctx context.Context, host string) ([]string, error)

// RunDNS performs every enabled DNS path and assembles the result.
func RunDNS(ctx context.Context, opts DNSOptions, sys SystemResolver) model.DNSResult {
	res := model.DNSResult{Host: opts.Host}
	if ip := net.ParseIP(opts.Host); ip != nil {
		res.Skipped = true
		res.SkippedReason = i18n.T(opts.lang(), i18n.MsgProbeDNSIPLiteral)
		res.SystemIPs = []string{ip.String()}
		res.ReferenceIPs = []string{ip.String()}
		return res
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 4 * time.Second
	}

	// 1. System resolver (what an application sees).
	if sys != nil {
		src := model.DNSSource{Name: "system", Kind: "system"}
		start := time.Now()
		sctx, cancel := context.WithTimeout(ctx, timeout)
		ips, err := sys(sctx, opts.Host)
		cancel()
		src.DurationMs = msSince(start)
		if err != nil {
			src.Err = err.Error()
		} else {
			src.IPs = ips
			res.SystemIPs = ips
		}
		res.Sources = append(res.Sources, src)
	}

	// 2. Raw UDP to every configured nameserver. This shows whether the
	// hijack is in the resolver configuration or in the network path.
	if opts.EnableUDP {
		for _, ns := range opts.Nameservers {
			src := queryUDP(ctx, ns, opts.Host, timeout)
			res.Sources = append(res.Sources, src)
		}
	}

	// 3. Authenticated reference via DoH. A TLS-validated answer cannot be
	// faked by a TUN unless there is also a MITM CA installed.
	if opts.EnableDoH {
		for _, ep := range opts.DoH {
			src := queryDoH(ctx, ep, opts.Host, timeout)
			res.Sources = append(res.Sources, src)
			if src.Err == "" && len(src.IPs) > 0 {
				res.ReferenceIPs = src.IPs
				res.ReferenceVia = "doh:" + ep.Name
				break
			}
		}
	}

	res.FakeIP, res.FakeIPReason = classifyFakeIP(res.SystemIPs)
	res.Hijacked, res.HijackReason = detectHijack(res, opts.lang())
	return res
}

func classifyFakeIP(ips []string) (bool, string) {
	if ip, reason := netparse.AnyFakeIP(ips); ip != "" {
		return true, reason
	}
	return false, ""
}

// detectHijack compares the system answer against the authenticated reference.
func detectHijack(res model.DNSResult, lang i18n.Lang) (bool, string) {
	if len(res.SystemIPs) == 0 {
		return false, ""
	}
	if ip, reason := netparse.AnyFakeIP(res.SystemIPs); ip != "" {
		if len(res.ReferenceIPs) > 0 {
			return true, i18n.T(lang, i18n.MsgProbeDNSHijackRef, i18n.Vars{
				"ip": ip, "reason": reason, "via": res.ReferenceVia,
				"ips": strings.Join(res.ReferenceIPs, ", "),
			})
		}
		return true, i18n.T(lang, i18n.MsgProbeDNSHijackFakeIP, i18n.Vars{"ip": ip, "reason": reason})
	}
	if len(res.ReferenceIPs) > 0 && !netparse.SameAddressSet(res.SystemIPs, res.ReferenceIPs) {
		// Both public but different: could be CDN geo variance, still worth a
		// note rather than a hijack verdict.
		return false, i18n.T(lang, i18n.MsgProbeDNSHijackMismatch, i18n.Vars{"via": res.ReferenceVia})
	}
	return false, ""
}

func sameSet(a, b []string) bool {
	return netparse.SameAddressSet(a, b)
}

func msSince(t time.Time) float64 {
	return float64(time.Since(t).Microseconds()) / 1000.0
}

func queryUDP(ctx context.Context, server, host string, timeout time.Duration) model.DNSSource {
	src := model.DNSSource{Name: "udp:" + server, Kind: "udp", Server: server}
	start := time.Now()
	ips, rcode, err := queryUDPOnce(ctx, server, host, TypeA, timeout)
	if err == nil && len(ips) == 0 && rcode == RcodeNoError {
		ips6, _, err6 := queryUDPOnce(ctx, server, host, TypeAAAA, timeout)
		if err6 == nil {
			ips = ips6
		}
	}
	src.DurationMs = msSince(start)
	if err != nil {
		src.Err = err.Error()
		return src
	}
	if rcode != RcodeNoError {
		src.Err = "server returned " + RcodeString(rcode)
		return src
	}
	src.IPs = ips
	return src
}

func queryUDPOnce(ctx context.Context, server, host string, qtype uint16, timeout time.Duration) ([]string, int, error) {
	ips, rcode, _, err := queryUDPWithTC(ctx, server, host, qtype, timeout)
	return ips, rcode, err
}

// queryUDPWithTC performs one raw UDP query and reports whether the answer was
// truncated (TC=1). A truncated UDP answer means the real answer did not fit in
// 512 bytes, so it is re-queried over TCP 53 (2-byte big-endian length prefix)
// before the (partial) UDP answer is used.
func queryUDPWithTC(ctx context.Context, server, host string, qtype uint16, timeout time.Duration) ([]string, int, bool, error) {
	addr := server
	if !strings.Contains(addr, ":") {
		addr = net.JoinHostPort(addr, "53")
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, 0, false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	q, err := BuildQuery(host, qtype, uint16(rand.Intn(1<<16)))
	if err != nil {
		return nil, 0, false, err
	}
	if _, err := conn.Write(q); err != nil {
		return nil, 0, false, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, false, err
	}
	msg, err := ParseMessage(buf[:n])
	if err != nil {
		return nil, 0, false, err
	}
	if msg.TC {
		ips, rcode, tcpErr := queryTCPOnce(ctx, server, host, qtype, timeout)
		if tcpErr == nil {
			return ips, rcode, true, nil
		}
		// Fall back to whatever the truncated UDP answer carried.
	}
	return msg.IPs(), msg.Rcode, msg.TC, nil
}

// queryTCPOnce performs one DNS query over TCP 53, framing the message with the
// 2-byte big-endian length prefix RFC 1035 §4.2.2 requires.
func queryTCPOnce(ctx context.Context, server, host string, qtype uint16, timeout time.Duration) ([]string, int, error) {
	addr := server
	if !strings.Contains(addr, ":") {
		addr = net.JoinHostPort(addr, "53")
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	q, err := BuildQuery(host, qtype, uint16(rand.Intn(1<<16)))
	if err != nil {
		return nil, 0, err
	}
	framed := make([]byte, 2, len(q)+2)
	binary.BigEndian.PutUint16(framed, uint16(len(q)))
	framed = append(framed, q...)
	if _, err := conn.Write(framed); err != nil {
		return nil, 0, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n < 12 {
		return nil, 0, ErrTruncated
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, 0, err
	}
	msg, err := ParseMessage(buf)
	if err != nil {
		return nil, 0, err
	}
	return msg.IPs(), msg.Rcode, nil
}

func queryDoH(ctx context.Context, ep DoHEndpoint, host string, timeout time.Duration) model.DNSSource {
	src := model.DNSSource{Name: "doh:" + ep.Name, Kind: "doh", Server: ep.DialIP}
	start := time.Now()
	ips, err := dohLookup(ctx, ep, host, TypeA, timeout)
	if err == nil && len(ips) == 0 {
		ips6, err6 := dohLookup(ctx, ep, host, TypeAAAA, timeout)
		if err6 == nil {
			ips = ips6
		}
	}
	src.DurationMs = msSince(start)
	if err != nil {
		src.Err = err.Error()
		return src
	}
	src.IPs = ips
	return src
}

func dohLookup(ctx context.Context, ep DoHEndpoint, host string, qtype uint16, timeout time.Duration) ([]string, error) {
	q, err := BuildQuery(host, qtype, uint16(rand.Intn(1<<16)))
	if err != nil {
		return nil, err
	}
	b64 := base64.RawURLEncoding.EncodeToString(q)
	url := ep.URL + "?dns=" + b64

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")

	client := dohHTTPClient(ep, timeout)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH %s returned HTTP %d", ep.Name, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	msg, err := ParseMessage(body)
	if err != nil {
		return nil, err
	}
	if msg.Rcode != RcodeNoError {
		return nil, errors.New("DoH " + ep.Name + " returned " + RcodeString(msg.Rcode))
	}
	return msg.IPs(), nil
}

func dohHTTPClient(ep DoHEndpoint, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			ServerName: ep.SNI,
			NextProtos: []string{"h2", "http/1.1"},
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				port = "443"
			}
			// Pin the dial target to the reference resolver's literal IP.
			return dialer.DialContext(ctx, network, net.JoinHostPort(ep.DialIP, port))
		},
		TLSHandshakeTimeout: timeout,
	}
	return &http.Client{Transport: tr, Timeout: timeout * 2}
}
