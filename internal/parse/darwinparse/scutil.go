// Package darwinparse holds pure parsers for macOS command output. They are
// deliberately build-tag free so that `go test ./...` exercises them on any
// host and so that the real collector can stay a thin exec wrapper.
package darwinparse

import (
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// ParseScutilDNS parses `scutil --dns`.
//
// Real shape (macOS 15/26/27):
//
//	DNS configuration
//
//	resolver #1
//	  nameserver[0] : 114.114.114.114
//	  flags    : Request A records
//	  reach    : 0x00000002 (Reachable)
//
//	resolver #2
//	  domain   : local
//	  options  : mdns
//	  timeout  : 5
//	  flags    : Request A records
//	  reach    : 0x00000000 (Not Reachable)
//	  order    : 300000
//
//	DNS configuration (for scoped queries)
//
//	resolver #1
//	  nameserver[0] : 114.114.114.114
//	  if_index : 12 (en0)
//	  flags    : Scoped, Request A records
//	  reach    : 0x00000002 (Reachable)
//
// The "scoped queries" section repeats resolver numbers with an if_index, so we
// key resolvers on (section, index) instead of index alone.
func ParseScutilDNS(out string) *model.DNSConfig {
	cfg := &model.DNSConfig{Raw: out}
	scoped := false
	var cur *model.Resolver
	var curIdx int

	flush := func() {
		if cur != nil {
			cfg.Resolvers = append(cfg.Resolvers, *cur)
			cur = nil
		}
	}

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "DNS configuration (for scoped queries)"):
			flush()
			scoped = true
		case strings.HasPrefix(trimmed, "DNS configuration"):
			flush()
			scoped = false
		case strings.HasPrefix(trimmed, "resolver #"):
			flush()
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trimmed, "resolver #")))
			if err != nil {
				continue
			}
			curIdx = n
			cur = &model.Resolver{Index: curIdx, Scoped: scoped}
		default:
			if cur == nil {
				continue
			}
			applyResolverField(cur, trimmed)
		}
	}
	flush()
	return cfg
}

func applyResolverField(r *model.Resolver, line string) {
	key, value, ok := splitKV(line)
	if !ok {
		return
	}
	switch {
	case strings.HasPrefix(key, "nameserver["):
		r.Nameservers = append(r.Nameservers, value)
	case key == "domain":
		r.Domain = value
	case key == "options":
		r.Options = append(r.Options, splitList(value)...)
	case key == "flags":
		r.Flags = value
	case key == "reach":
		r.Reach = value
	case key == "order":
		if n, err := strconv.Atoi(value); err == nil {
			r.Order = n
		}
	case key == "timeout":
		if n, err := strconv.Atoi(value); err == nil {
			r.Timeout = n
		}
	case key == "if_index":
		// "12 (en0)"
		parts := strings.Fields(value)
		if len(parts) > 0 {
			if n, err := strconv.Atoi(parts[0]); err == nil {
				r.IfIndex = n
			}
		}
		if len(parts) > 1 {
			r.IfName = strings.Trim(parts[1], "()")
		}
	}
}

// splitKV splits "  nameserver[0] : 114.114.114.114" into key/value. The
// separator is " : " but some lines use "  : ".
func splitKV(line string) (string, string, bool) {
	i := strings.Index(line, ":")
	if i < 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:i])
	value := strings.TrimSpace(line[i+1:])
	if key == "" {
		return "", "", false
	}
	return key, value, true
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ParseScutilProxy parses `scutil --proxy`.
//
//	DNS configuration is not involved here; the real shape is:
//	<dictionary> {
//	  FTPPassive : 1
//	  HTTPEnable : 0
//	  HTTPProxy : 127.0.0.1
//	  HTTPPort : 7890
//	  HTTPSEnable : 0
//	  SOCKSEnable : 0
//	  ProxyAutoConfigEnable : 0
//	  ProxyAutoConfigURLString : http://...
//	}
func ParseScutilProxy(out string) *model.SystemProxy {
	sp := &model.SystemProxy{Raw: out}
	kv := map[string]string{}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || line == "<dictionary> {" || line == "}" {
			continue
		}
		key, value, ok := splitKV(line)
		if !ok {
			continue
		}
		kv[key] = value
	}
	sp.HTTPEnabled = kv["HTTPEnable"] == "1"
	sp.HTTPSEnabled = kv["HTTPSEnable"] == "1"
	sp.SOCKSEnabled = kv["SOCKSEnable"] == "1"
	sp.PACEnabled = kv["ProxyAutoConfigEnable"] == "1"
	sp.HTTPAddr = joinHostPort(kv["HTTPProxy"], kv["HTTPPort"])
	sp.HTTPSAddr = joinHostPort(kv["HTTPSProxy"], kv["HTTPSPort"])
	sp.SOCKSAddr = joinHostPort(kv["SOCKSProxy"], kv["SOCKSPort"])
	sp.PACURL = kv["ProxyAutoConfigURLString"]
	return sp
}

func joinHostPort(host, port string) string {
	if host == "" {
		return ""
	}
	if port == "" {
		return host
	}
	return host + ":" + port
}
