package netparse

import (
	"net"
	"net/url"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// proxyEnvKeys is the ordered list of environment variables we inspect.
// Lowercase variants are included because many CLIs only honour those.
var proxyEnvKeys = []struct {
	field  string
	keys   []string
	assign func(*model.EnvProxy, string)
}{
	{"http_proxy", []string{"HTTP_PROXY", "http_proxy"}, func(e *model.EnvProxy, v string) { e.HTTPProxy = v }},
	{"https_proxy", []string{"HTTPS_PROXY", "https_proxy"}, func(e *model.EnvProxy, v string) { e.HTTPSProxy = v }},
	{"all_proxy", []string{"ALL_PROXY", "all_proxy"}, func(e *model.EnvProxy, v string) { e.AllProxy = v }},
	{"no_proxy", []string{"NO_PROXY", "no_proxy"}, func(e *model.EnvProxy, v string) { e.NoProxy = v }},
}

// EnvProxyFrom reads proxy variables out of a lookup function (normally
// os.LookupEnv). It is a function so tests can inject a fake environment.
func EnvProxyFrom(lookup func(string) (string, bool)) model.EnvProxy {
	var e model.EnvProxy
	for _, spec := range proxyEnvKeys {
		for _, k := range spec.keys {
			if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
				spec.assign(&e, strings.TrimSpace(v))
				e.SetKeys = append(e.SetKeys, k)
				break
			}
		}
	}
	return e
}

// NormalizeProxyURL makes a proxy URL usable by net/http and by our own
// dialer. Bare `host:port` and `socks5://host:port` shorthand are accepted.
func NormalizeProxyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", &url.Error{Op: "parse", URL: raw, Err: errInvalidProxyHost}
	}
	return u.String(), nil
}

type proxyErr string

func (e proxyErr) Error() string { return string(e) }

const errInvalidProxyHost = proxyErr("proxy URL has no host")

// ProxyKind returns the transport family of a proxy URL.
func ProxyKind(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		return "http"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "unknown"
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return "http-connect"
	case "socks5", "socks5h", "socks":
		return "socks5"
	default:
		return strings.ToLower(u.Scheme)
	}
}

// ProxyHostPort extracts host and port from a proxy URL, defaulting the port
// by scheme.
func ProxyHostPort(raw string) (string, int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0
	}
	host := u.Hostname()
	if host == "" {
		return "", 0
	}
	port := 0
	if p := u.Port(); p != "" {
		port = atoiSafe(p)
	}
	if port == 0 {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = 443
		case "socks5", "socks5h", "socks":
			port = 1080
		default:
			port = 8080
		}
	}
	return host, port
}

func atoiSafe(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// NoProxyMatches reports whether host is exempted by a NO_PROXY list.
func NoProxyMatches(noProxy, host string) bool {
	if strings.TrimSpace(noProxy) == "" {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, entry := range strings.Split(noProxy, ",") {
			entry = strings.ToLower(strings.TrimSpace(entry))
			if entry == "" {
				continue
			}
			if entry == "*" {
				return true
			}
			if _, n, err := net.ParseCIDR(entry); err == nil && n.Contains(ip) {
				return true
			}
			if entry == host {
				return true
			}
		}
		return false
	}
	for _, entry := range strings.Split(noProxy, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		entry = strings.TrimPrefix(entry, ".")
		if host == entry || strings.HasSuffix(host, "."+entry) {
			return true
		}
		// CIDR entries never match a hostname.
		if strings.Contains(entry, "/") {
			continue
		}
	}
	return false
}

// CommonProxyPorts are the ports we probe on loopback when looking for a local
// proxy daemon that we cannot see through `lsof` (root-owned listeners).
var CommonProxyPorts = []int{
	7890, 7891, 7892, 7897, 7899, 7898,
	1080, 1081, 1085, 10808, 10809,
	6152, 6153, 8888, 8889, 9090,
	20171, 20172, 33210, 33211, 4780, 4000,
}

// IsLoopbackHost reports whether a host string points at the local machine.
func IsLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}
