package netparse

import (
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// agentPattern maps a substring of a process command line onto a known
// network-manipulating daemon. Order matters: the first match wins, so the more
// specific patterns come first.
type agentPattern struct {
	match string
	kind  string
	name  string
}

var agentPatterns = []agentPattern{
	{"verge-mihomo", "mihomo", "Clash Verge (mihomo core)"},
	{"clash-verge-service", "clash", "Clash Verge service"},
	{"clash-verge", "clash", "Clash Verge"},
	{"party.mihomo.helper", "mihomo", "Mihomo privileged helper"},
	{"mihomo", "mihomo", "Mihomo"},
	{"clash-meta", "clash", "Clash.Meta"},
	{"clash", "clash", "Clash"},
	{"surge", "surge", "Surge"},
	{"sing-box", "sing-box", "sing-box"},
	{"singbox", "sing-box", "sing-box"},
	{"sfa", "sing-box", "sing-box (SFA)"},
	{"shadowrocket", "shadowrocket", "Shadowrocket"},
	{"quantumult", "quantumult", "Quantumult"},
	{"loon", "loon", "Loon"},
	{"stash", "stash", "Stash"},
	{"xray", "xray", "Xray"},
	{"v2ray", "v2ray", "V2Ray"},
	{"io.tailscale.ipn.macsys.network-extension", "tailscale", "Tailscale network extension"},
	{"tailscaled", "tailscale", "tailscaled"},
	{"tailscale", "tailscale", "Tailscale"},
	{"wireguard", "wireguard", "WireGuard"},
	{"wg-quick", "wireguard", "wg-quick"},
	{"openvpn", "openvpn", "OpenVPN"},
	{"anyconnect", "anyconnect", "Cisco AnyConnect"},
	{"globalprotect", "globalprotect", "Palo Alto GlobalProtect"},
	{"forticlient", "forticlient", "FortiClient"},
	{"zscaler", "zscaler", "Zscaler"},
	{"netskope", "netskope", "Netskope"},
	{"cloudflare-warp", "warp", "Cloudflare WARP"},
	{"warp-svc", "warp", "Cloudflare WARP"},
	{"zerotier", "zerotier", "ZeroTier"},
	{"outline", "outline", "Outline"},
	{"proxyman", "proxyman", "Proxyman (MITM proxy)"},
	{"mitmproxy", "mitmproxy", "mitmproxy"},
	{"charles", "charles", "Charles Proxy"},
	{"fiddler", "fiddler", "Fiddler"},
}

// AgentKindFor returns the daemon classification for a command line, or "" when
// the process is not a recognised network agent.
func AgentKindFor(args string) (kind, name, match string) {
	lower := strings.ToLower(args)
	for _, p := range agentPatterns {
		if strings.Contains(lower, p.match) {
			return p.kind, p.name, p.match
		}
	}
	return "", "", ""
}

// ParsePS parses the output of `ps -Ao pid,ppid,user,comm,args` (the exact
// format used by our platform collectors). Header and blank lines are skipped.
func ParsePS(out string) []model.Agent {
	var agents []model.Agent
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "PID") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		user := fields[2]
		comm := fields[3]
		args := strings.Join(fields[3:], " ")
		kind, name, match := AgentKindFor(args)
		if kind == "" {
			continue
		}
		agents = append(agents, model.Agent{
			PID:   pid,
			User:  user,
			Kind:  kind,
			Name:  name,
			Comm:  comm,
			Path:  comm,
			Args:  args,
			Match: match,
		})
	}
	return agents
}

// ParsePSAll parses `ps` output into (pid, command) pairs without filtering,
// used by --proc to locate a process by name.
func ParsePSAll(out string) []ProcEntry {
	var out2 []ProcEntry
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "PID") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		out2 = append(out2, ProcEntry{
			PID:  pid,
			User: fields[2],
			Comm: fields[3],
			Args: strings.Join(fields[3:], " "),
		})
	}
	return out2
}

// ProcEntry is one row of a `ps` listing.
type ProcEntry struct {
	PID  int
	User string
	Comm string
	Args string
}

// MatchProcs returns the PIDs whose command or full argument list contains the
// requested name (case-insensitive substring match).
func MatchProcs(entries []ProcEntry, name string) []int {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return nil
	}
	var pids []int
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Comm), name) ||
			strings.Contains(strings.ToLower(e.Args), name) {
			pids = append(pids, e.PID)
		}
	}
	return pids
}
