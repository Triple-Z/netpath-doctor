package netparse

import (
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// ParseLsofSockets parses the output of
//
//	lsof -Pan -p <pid> -i
//
// Real-world shape (macOS):
//
//	COMMAND    PID    USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
//	opencode 20005 devuser    6u  IPv4 0x1111111111111111      0t0  TCP 127.0.0.1:50001 (LISTEN)
//	opencode 20005 devuser   10u  IPv4 0x2222222222222222      0t0  TCP 198.18.0.1:50002->198.18.1.63:443 (ESTABLISHED)
//
// Only the PID column is trusted for filtering: on macOS a non-root `lsof -p
// <root-pid>` silently falls back to dumping *every* socket it can see, so the
// caller must filter by PID and must not assume the output is scoped.
func ParseLsofSockets(out string) []model.Socket {
	var socks []model.Socket
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "COMMAND") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		pid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		s := model.Socket{
			Command: fields[0],
			PID:     pid,
			User:    fields[2],
			FD:      fields[3],
			Family:  fields[4],
			Raw:     line,
		}
		// Locate the NAME field: it starts at the token that begins with
		// TCP or UDP and contains a colon.
		nameIdx := -1
		for i := 5; i < len(fields); i++ {
			if fields[i] == "TCP" || fields[i] == "UDP" {
				if i+1 < len(fields) {
					nameIdx = i + 1
					s.Proto = fields[i]
				}
				break
			}
		}
		if nameIdx < 0 {
			continue
		}
		name := fields[nameIdx]
		rest := fields[nameIdx+1:]
		if len(rest) > 0 {
			state := strings.Trim(rest[len(rest)-1], "()")
			if state != "" && !strings.Contains(state, ":") {
				s.State = state
			}
		}
		local, remote := splitLsofName(name)
		s.LocalAddr, s.LocalPort = splitHostPortLoose(local)
		if remote != "" {
			s.RemoteAddr, s.RemotePort = splitHostPortLoose(remote)
		}
		socks = append(socks, s)
	}
	return socks
}

// splitLsofName splits "local->remote" or a bare "local".
func splitLsofName(name string) (string, string) {
	if i := strings.Index(name, "->"); i >= 0 {
		return name[:i], name[i+2:]
	}
	return name, ""
}

// splitHostPortLoose handles "198.18.0.152:443", "[fe80::1]:443" and "*:7000".
func splitHostPortLoose(s string) (string, int) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0
	}
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return s, 0
	}
	host := s[:idx]
	portStr := s[idx+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return s, 0
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return host, port
}

// ParseLsofListeners parses `lsof -nP -iTCP -sTCP:LISTEN` output into
// listeners.
func ParseLsofListeners(out string) []model.Listener {
	var ls []model.Listener
	for _, s := range ParseLsofSockets(out) {
		if !strings.EqualFold(s.State, "LISTEN") {
			continue
		}
		ls = append(ls, model.Listener{
			Command: s.Command,
			PID:     s.PID,
			User:    s.User,
			Proto:   s.Proto,
			Addr:    s.LocalAddr,
			Port:    s.LocalPort,
			Raw:     s.Raw,
		})
	}
	return ls
}

// FilterSocketsByPID keeps only the sockets owned by the given PID.
func FilterSocketsByPID(socks []model.Socket, pid int) []model.Socket {
	var out []model.Socket
	for _, s := range socks {
		if s.PID == pid {
			out = append(out, s)
		}
	}
	return out
}

// LsofScopedToPID reports whether an `lsof -p <pid>` output really was scoped
// to the requested PID. When it is not (root-owned target seen by a non-root
// caller), lsof prints every visible socket instead.
func LsofScopedToPID(socks []model.Socket, pid int) bool {
	if len(socks) == 0 {
		return true
	}
	for _, s := range socks {
		if s.PID == pid {
			return true
		}
	}
	return false
}
