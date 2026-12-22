package darwinparse

import (
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// ParseRouteGet parses `route -n get <ip>`.
//
// Real shape:
//
//	   route to: 1.1.1.1
//	destination: 203.0.113.0
//	       mask: 255.0.0.0
//	    gateway: 198.18.0.1
//	  interface: utun1024
//	      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>
//	 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
//	       0         0         0         0         0         0      1500         0
//
// `gateway` is absent for on-link routes, and `mask` can be the literal
// "default". The trailing statistics line carries the MTU, which is why we look
// for a line of pure integers after the flags line.
func ParseRouteGet(out, queried string) *model.Route {
	r := &model.Route{Queried: queried, Raw: out, Source: "route -n get"}
	sawStatsHeader := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "recvpipe") && strings.Contains(trimmed, "mtu") {
			sawStatsHeader = true
			continue
		}
		if sawStatsHeader && isAllDigitsAndSpaces(trimmed) {
			f := strings.Fields(trimmed)
			// recvpipe sendpipe ssthresh rtt rttvar hopcount mtu expire
			if len(f) >= 8 {
				if n, err := strconv.Atoi(f[6]); err == nil {
					r.MTU = n
				}
			}
			sawStatsHeader = false
			continue
		}
		key, value, ok := splitKV(trimmed)
		if !ok {
			continue
		}
		switch key {
		case "route to":
			if r.Queried == "" {
				r.Queried = value
			}
		case "destination":
			r.Destination = value
		case "mask":
			r.Mask = value
		case "gateway":
			r.Gateway = value
		case "interface":
			r.Interface = value
		case "flags":
			r.Flags = parseFlags(value)
		}
	}
	return r
}

func parseFlags(v string) []string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "<")
	v = strings.TrimSuffix(v, ">")
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isAllDigitsAndSpaces(s string) bool {
	hasDigit := false
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == ' ' || r == '\t':
		default:
			return false
		}
	}
	return hasDigit
}

// RouteEntry is one row of `netstat -rn -f inet`.
type RouteEntry struct {
	Destination string
	Gateway     string
	Flags       string
	Netif       string
	Expire      string
}

// ParseNetstatRoutes parses `netstat -rn -f inet`.
//
// Real shape:
//
//	Routing tables
//
//	Internet:
//	Destination        Gateway            Flags               Netif Expire
//	default            192.168.1.1        UGScg                 en0
//	1                  198.18.0.1         UGSc             utun1024
//	2/7                198.18.0.1         UGSc             utun1024
//	100.64/10          link#27            UCS                 utun8
//	169.254            link#12            UCS                   en0      !
func ParseNetstatRoutes(out string) []RouteEntry {
	var entries []RouteEntry
	inTable := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "Internet:") {
			inTable = true
			continue
		}
		if strings.HasPrefix(trimmed, "Internet6:") {
			inTable = false
			continue
		}
		if !inTable {
			continue
		}
		if strings.HasPrefix(trimmed, "Destination") {
			continue
		}
		f := strings.Fields(trimmed)
		if len(f) < 4 {
			continue
		}
		e := RouteEntry{
			Destination: f[0],
			Gateway:     f[1],
			Flags:       f[2],
			Netif:       f[3],
		}
		if len(f) > 4 {
			e.Expire = f[4]
		}
		entries = append(entries, e)
	}
	return entries
}
