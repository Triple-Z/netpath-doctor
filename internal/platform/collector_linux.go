//go:build linux

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/linuxparse"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

type linuxCollector struct{}

// New returns the Linux collector.
func New() Collector { return &linuxCollector{} }

func (l *linuxCollector) Name() string { return "linux" }

func (l *linuxCollector) DNSConfig(ctx context.Context) (*model.DNSConfig, error) {
	// resolvectl / systemd-resolved is authoritative when present, because it
	// also exposes per-link resolvers that /etc/resolv.conf hides.
	if have("resolvectl") {
		out, err := run(ctx, defaultCmdTimeout, "resolvectl", "status")
		if err == nil && strings.TrimSpace(out) != "" {
			cfg := linuxparse.ParseResolvectl(out)
			if len(cfg.Resolvers) > 0 {
				return cfg, nil
			}
		}
	}
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	return linuxparse.ParseResolvConf(string(data)), nil
}

func (l *linuxCollector) SystemProxy(ctx context.Context) (*model.SystemProxy, error) {
	// Linux has no single system proxy database; the desktop environment ones
	// (GNOME/KDE) are out of scope for v0.1. Environment variables are handled
	// separately by the CLI.
	return nil, nil
}

func (l *linuxCollector) RouteTo(ctx context.Context, ip net.IP) (*model.Route, error) {
	if ip == nil {
		return nil, errors.New("nil ip")
	}
	if !have("ip") {
		return nil, errors.New("iproute2 (`ip`) not available")
	}
	out, err := run(ctx, defaultCmdTimeout, "ip", "-j", "route", "get", ip.String())
	if err != nil || strings.TrimSpace(out) == "" {
		out2, err2 := run(ctx, defaultCmdTimeout, "ip", "route", "get", ip.String())
		if err2 != nil {
			return &model.Route{Queried: ip.String(), Err: err2.Error(), Raw: out2}, err2
		}
		return linuxparse.ParseIPRouteGet(out2, ip.String()), nil
	}
	return linuxparse.ParseIPRouteGet(out, ip.String()), nil
}

func (l *linuxCollector) Interfaces(ctx context.Context) ([]model.Interface, error) {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil, err
	}
	var out []model.Interface
	for _, e := range entries {
		iface, err := l.Interface(ctx, e.Name())
		if err != nil {
			continue
		}
		out = append(out, *iface)
	}
	return out, nil
}

func (l *linuxCollector) Interface(ctx context.Context, name string) (*model.Interface, error) {
	if name == "" {
		return nil, errors.New("empty interface name")
	}
	base := filepath.Join("/sys/class/net", name)
	if _, err := os.Stat(base); err != nil {
		return nil, fmt.Errorf("interface %s not found", name)
	}
	s := linuxparse.SysfsIface{Name: name}
	s.Operstate = readSysfsString(filepath.Join(base, "operstate"))
	s.Type = readSysfsString(filepath.Join(base, "type"))
	s.MACAddress = readSysfsString(filepath.Join(base, "address"))
	s.MTU, _ = strconv.Atoi(readSysfsString(filepath.Join(base, "mtu")))
	if _, err := os.Stat(filepath.Join(base, "wireguard")); err == nil {
		s.WireGuard = true
	}

	addrs := interfaceAddrs(name)
	kind, vendor := linuxparse.ClassifySysfsIface(s, addrs)

	iface := &model.Interface{
		Name:   name,
		MTU:    s.MTU,
		Status: s.Operstate,
		Kind:   kind,
		Vendor: vendor,
		Media:  s.MACAddress,
	}
	for _, a := range addrs {
		if strings.Contains(a, ":") {
			iface.IPv6 = append(iface.IPv6, a)
		} else {
			iface.IPv4 = append(iface.IPv4, a)
		}
	}
	return iface, nil
}

func readSysfsString(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func interfaceAddrs(name string) []string {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

func (l *linuxCollector) RouteTable(ctx context.Context) ([]RouteTableEntry, error) {
	if !have("ip") {
		return nil, errors.New("iproute2 (`ip`) not available")
	}
	out, err := run(ctx, defaultCmdTimeout, "ip", "route", "show", "table", "all")
	if err != nil {
		return nil, err
	}
	return parseIPRouteTableAll(out), nil
}

// ipRouteTypeKeywords are the leading tokens `ip route` prints instead of a
// destination when a route is not an ordinary unicast entry.
var ipRouteTypeKeywords = map[string]bool{
	"unicast": true, "local": true, "broadcast": true, "unreachable": true,
	"prohibit": true, "blackhole": true, "throw": true, "nat": true,
	"xresolve": true, "multicast": true, "anycast": true,
}

// parseIPRouteTableAll turns `ip route show table all` output into normalised
// entries.
//
// The first token of a row is *not* always a destination: the `table local`
// rows start with the route type (`local 127.0.0.1 dev lo ...`,
// `broadcast 127.255.255.255 dev lo ...`). Treating that keyword as a
// destination produced garbage entries that could not be parsed as a network,
// so those rows are now skipped entirely — they are local plumbing, never a
// route that can capture internet traffic.
func parseIPRouteTableAll(out string) []RouteTableEntry {
	var entries []RouteTableEntry
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if ipRouteTypeKeywords[f[0]] {
			// `local` / `broadcast` rows only ever describe this host's own
			// addresses; they are not routes towards anything.
			switch f[0] {
			case "local", "broadcast":
				continue
			}
			f = f[1:]
			if len(f) == 0 {
				continue
			}
		}
		e := RouteTableEntry{Destination: f[0]}
		table := ""
		for i := 0; i < len(f)-1; i++ {
			switch f[i] {
			case "via":
				e.Gateway = f[i+1]
			case "dev":
				e.Interface = f[i+1]
			case "table":
				table = f[i+1]
			}
		}
		if table == "local" {
			// Everything in the `local` table describes this host's own
			// addresses; it can never be a tunnel hijack candidate.
			continue
		}
		hijack, prefix := netparse.IsTunnelHijackRoute(e.Destination, e.Gateway, e.Interface)
		e.PrefixLen = prefix
		e.CatchAll = hijack
		entries = append(entries, e)
	}
	return entries
}

// IPRules exposes `ip rule list` for the diagnose layer.
func (l *linuxCollector) IPRules(ctx context.Context) []linuxparse.IPRule {
	if !have("ip") {
		return nil
	}
	out, err := run(ctx, defaultCmdTimeout, "ip", "rule", "list")
	if err != nil {
		return nil
	}
	return linuxparse.ParseIPRule(out)
}

func (l *linuxCollector) Agents(ctx context.Context) ([]model.Agent, error) {
	out, err := run(ctx, defaultCmdTimeout, "ps", "-Ao", "pid,ppid,user,comm,args")
	if err != nil {
		return nil, err
	}
	return netparse.ParsePS(out), nil
}

func (l *linuxCollector) Listeners(ctx context.Context) ([]model.Listener, error) {
	if !have("ss") {
		return nil, errors.New("`ss` (iproute2) not available")
	}
	out, err := run(ctx, defaultCmdTimeout, "ss", "-ltnup")
	if err != nil {
		return nil, err
	}
	var ls []model.Listener
	for _, s := range linuxparse.ParseSS(out) {
		if s.State != "LISTEN" && s.State != "UNCONN" {
			continue
		}
		ls = append(ls, model.Listener{
			Command: s.Command,
			PID:     s.PID,
			Proto:   s.Proto,
			Addr:    s.LocalAddr,
			Port:    s.LocalPort,
			Raw:     s.Raw,
		})
	}
	return ls, nil
}

func (l *linuxCollector) ProcessSockets(ctx context.Context, pid int) ([]model.Socket, error) {
	if have("ss") {
		out, err := run(ctx, defaultCmdTimeout, "ss", "-tunp")
		if err == nil {
			var mine []model.Socket
			for _, s := range linuxparse.ParseSS(out) {
				if s.PID == pid {
					mine = append(mine, s)
				}
			}
			if len(mine) > 0 {
				return mine, nil
			}
		}
	}
	return procSockets(pid)
}

// procSockets is the /proc fallback used when `ss` cannot see the process
// (for example inside a container without NET_ADMIN).
func procSockets(pid int) ([]model.Socket, error) {
	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, err
	}
	inodes := map[string]bool{}
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			inodes[target[len("socket:["):len(target)-1]] = true
		}
	}
	if len(inodes) == 0 {
		return nil, nil
	}
	var socks []model.Socket
	for _, f := range []struct {
		path  string
		proto string
	}{{"/proc/net/tcp", "TCP"}, {"/proc/net/tcp6", "TCP"}, {"/proc/net/udp", "UDP"}, {"/proc/net/udp6", "UDP"}} {
		data, err := os.ReadFile(f.path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			if !inodes[fields[9]] {
				continue
			}
			localHost, localPort := decodeProcAddr(fields[1])
			remoteHost, remotePort := decodeProcAddr(fields[2])
			s := model.Socket{
				PID:        pid,
				Proto:      f.proto,
				LocalAddr:  localHost,
				LocalPort:  localPort,
				RemoteAddr: remoteHost,
				RemotePort: remotePort,
				State:      procTCPState(fields[3]),
				Raw:        line,
			}
			socks = append(socks, s)
		}
	}
	return socks, nil
}

func decodeProcAddr(s string) (string, int) {
	host, port := s, 0
	if i := strings.LastIndex(s, ":"); i >= 0 {
		host = s[:i]
		if n, err := strconv.ParseUint(s[i+1:], 16, 32); err == nil {
			port = int(n)
		}
	}
	return decodeHexIP(host), port
}

func decodeHexIP(s string) string {
	if len(s) == 8 {
		b := make([]byte, 4)
		for i := 0; i < 4; i++ {
			v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
			if err != nil {
				return s
			}
			// /proc stores little-endian words.
			b[3-i] = byte(v)
		}
		return net.IP(b).String()
	}
	if len(s) == 32 {
		b := make([]byte, 16)
		for w := 0; w < 4; w++ {
			for i := 0; i < 4; i++ {
				v, err := strconv.ParseUint(s[w*8+i*2:w*8+i*2+2], 16, 8)
				if err != nil {
					return s
				}
				b[w*4+3-i] = byte(v)
			}
		}
		return net.IP(b).String()
	}
	return s
}

var procTCPStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

func procTCPState(s string) string { return procTCPStates[strings.ToUpper(s)] }

func (l *linuxCollector) PIDsByName(ctx context.Context, name string) ([]int, error) {
	out, err := run(ctx, defaultCmdTimeout, "ps", "-Ao", "pid,ppid,user,comm,args")
	if err != nil {
		return nil, err
	}
	return netparse.MatchProcs(netparse.ParsePSAll(out), name), nil
}

func (l *linuxCollector) SystemResolve(ctx context.Context, host string) ([]string, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP.String())
	}
	return out, nil
}

func (l *linuxCollector) NetworkServices(ctx context.Context) []string {
	if !have("nmcli") {
		return nil
	}
	out, err := run(ctx, defaultCmdTimeout, "nmcli", "-t", "-f", "NAME,TYPE", "connection", "show", "--active")
	if err != nil {
		return nil
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		names = append(names, line)
	}
	return names
}
