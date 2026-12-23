// Package linuxparse holds pure parsers for Linux command and /proc output.
// They are build-tag free so `go test ./...` can exercise them on any host.
package linuxparse

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// ipRouteGetJSON is the shape of `ip -j route get <ip>`.
type ipRouteGetJSON []struct {
	Dst       string            `json:"dst"`
	Gateway   string            `json:"gateway"`
	Dev       string            `json:"dev"`
	PreferSrc string            `json:"prefsrc"`
	Flags     []string          `json:"flags"`
	MTU       int               `json:"mtu"`
	Cache     []json.RawMessage `json:"cache"`
	Protocol  string            `json:"protocol"`
	Scope     string            `json:"scope"`
	Type      string            `json:"type"`
	UID       int               `json:"uid"`
	Table     string            `json:"table"`
}

// ParseIPRouteGet parses either the JSON (`ip -j route get`) or the textual
// (`ip route get`) form.
//
// Textual shape:
//
//	1.1.1.1 via 192.168.0.1 dev eth0 src 192.168.0.10 uid 1000
//	    cache expires 0sec
//
//	broadcast 127.0.0.1 dev lo src 127.0.0.1 uid 0
//	    cache <local,brd>
func ParseIPRouteGet(out, queried string) *model.Route {
	r := &model.Route{Queried: queried, Raw: out, Source: "ip route get"}
	trimmed := strings.TrimSpace(out)
	if strings.HasPrefix(trimmed, "[") {
		var j ipRouteGetJSON
		if err := json.Unmarshal([]byte(trimmed), &j); err == nil && len(j) > 0 {
			e := j[0]
			r.Destination = e.Dst
			r.Gateway = e.Gateway
			r.Interface = e.Dev
			r.Flags = e.Flags
			r.MTU = e.MTU
			if r.MTU == 0 {
				for _, raw := range e.Cache {
					var entry struct {
						MTU int `json:"mtu"`
					}
					if err := json.Unmarshal(raw, &entry); err == nil && entry.MTU > 0 {
						r.MTU = entry.MTU
						break
					}
				}
			}
			if e.Type != "" {
				r.Flags = append(r.Flags, "type="+e.Type)
			}
			if e.Table != "" {
				r.Flags = append(r.Flags, "table="+e.Table)
			}
			return r
		}
	}
	// Textual form: the first non-empty line carries everything we need.
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "cache") {
			continue
		}
		f := strings.Fields(line)
		r.Destination = f[0]
		for i := 0; i < len(f)-1; i++ {
			switch f[i] {
			case "via":
				r.Gateway = f[i+1]
			case "dev":
				r.Interface = f[i+1]
			case "src":
				r.Flags = append(r.Flags, "src="+f[i+1])
			case "uid":
				r.Flags = append(r.Flags, "uid="+f[i+1])
			case "table":
				r.Flags = append(r.Flags, "table="+f[i+1])
			case "mtu":
				if n, err := strconv.Atoi(f[i+1]); err == nil {
					r.MTU = n
				}
			}
		}
		break
	}
	return r
}

// IPRule is one row of `ip rule list`.
type IPRule struct {
	Priority int
	From     string
	To       string
	Table    string
	Action   string
	Raw      string
}

// ParseIPRule parses `ip rule list` (textual) or `ip -j rule list`.
//
// Textual shape:
//
//	0:	from all lookup local
//	100:	from all fwmark 0x1 lookup 100
//	32766:	from all lookup main
//	32767:	from all lookup default
func ParseIPRule(out string) []IPRule {
	var rules []IPRule
	trimmed := strings.TrimSpace(out)
	if strings.HasPrefix(trimmed, "[") {
		var j []struct {
			Priority int    `json:"priority"`
			From     string `json:"from"`
			To       string `json:"to"`
			Table    string `json:"table"`
			Action   string `json:"action"`
		}
		if err := json.Unmarshal([]byte(trimmed), &j); err == nil {
			for _, e := range j {
				rules = append(rules, IPRule{
					Priority: e.Priority,
					From:     e.From,
					To:       e.To,
					Table:    e.Table,
					Action:   e.Action,
				})
			}
			return rules
		}
	}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		prio, err := strconv.Atoi(strings.TrimSpace(line[:i]))
		if err != nil {
			continue
		}
		rest := strings.Fields(strings.TrimSpace(line[i+1:]))
		rule := IPRule{Priority: prio, Raw: line}
		for k := 0; k < len(rest); k++ {
			switch rest[k] {
			case "from":
				if k+1 < len(rest) {
					rule.From = rest[k+1]
					k++
				}
			case "to":
				if k+1 < len(rest) {
					rule.To = rest[k+1]
					k++
				}
			case "lookup", "table":
				if k+1 < len(rest) {
					rule.Table = rest[k+1]
					k++
				}
			case "fwmark":
				if k+1 < len(rest) {
					rule.Action = "fwmark " + rest[k+1]
					k++
				}
			}
		}
		if rule.Table == "" && len(rest) > 0 {
			rule.Table = rest[len(rest)-1]
		}
		rules = append(rules, rule)
	}
	return rules
}

// NonDefaultRules returns the rules that are not the three stock ones
// (local / main / default). Their presence means policy routing is in play,
// which is how most Linux TUN clients (mihomo, sing-box, clash) redirect
// traffic.
func NonDefaultRules(rules []IPRule) []IPRule {
	var out []IPRule
	for _, r := range rules {
		switch r.Table {
		case "local", "main", "default":
			if r.Priority == 0 || r.Priority == 32766 || r.Priority == 32767 {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}
