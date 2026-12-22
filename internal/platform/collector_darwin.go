//go:build darwin

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/darwinparse"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

type darwinCollector struct{}

// New returns the macOS collector.
func New() Collector { return &darwinCollector{} }

func (d *darwinCollector) Name() string { return "darwin" }

func (d *darwinCollector) DNSConfig(ctx context.Context) (*model.DNSConfig, error) {
	out, err := run(ctx, defaultCmdTimeout, "scutil", "--dns")
	if err != nil {
		return nil, err
	}
	return darwinparse.ParseScutilDNS(out), nil
}

func (d *darwinCollector) SystemProxy(ctx context.Context) (*model.SystemProxy, error) {
	if !have("scutil") {
		return nil, nil
	}
	out, err := run(ctx, defaultCmdTimeout, "scutil", "--proxy")
	if err != nil {
		return nil, err
	}
	return darwinparse.ParseScutilProxy(out), nil
}

func (d *darwinCollector) RouteTo(ctx context.Context, ip net.IP) (*model.Route, error) {
	if ip == nil {
		return nil, errors.New("nil ip")
	}
	out, err := run(ctx, defaultCmdTimeout, "route", "-n", "get", ip.String())
	if err != nil {
		return &model.Route{Queried: ip.String(), Err: err.Error(), Raw: out}, err
	}
	return darwinparse.ParseRouteGet(out, ip.String()), nil
}

func (d *darwinCollector) Interfaces(ctx context.Context) ([]model.Interface, error) {
	out, err := run(ctx, defaultCmdTimeout, "ifconfig", "-a")
	if err != nil {
		return nil, err
	}
	return darwinparse.ParseIfconfig(out), nil
}

func (d *darwinCollector) Interface(ctx context.Context, name string) (*model.Interface, error) {
	if name == "" {
		return nil, errors.New("empty interface name")
	}
	out, err := run(ctx, defaultCmdTimeout, "ifconfig", name)
	if err != nil {
		return nil, err
	}
	list := darwinparse.ParseIfconfig(out)
	if len(list) == 0 {
		return nil, fmt.Errorf("interface %s not found", name)
	}
	return &list[0], nil
}

func (d *darwinCollector) RouteTable(ctx context.Context) ([]RouteTableEntry, error) {
	out, err := run(ctx, defaultCmdTimeout, "netstat", "-rn", "-f", "inet")
	if err != nil {
		return nil, err
	}
	rows := darwinparse.ParseNetstatRoutes(out)
	entries := make([]RouteTableEntry, 0, len(rows))
	for _, r := range rows {
		hijack, prefix := netparse.IsTunnelHijackRoute(r.Destination, r.Gateway, r.Netif)
		entries = append(entries, RouteTableEntry{
			Destination: r.Destination,
			Gateway:     r.Gateway,
			Flags:       r.Flags,
			Interface:   r.Netif,
			PrefixLen:   prefix,
			CatchAll:    hijack,
		})
	}
	return entries, nil
}

func (d *darwinCollector) Agents(ctx context.Context) ([]model.Agent, error) {
	out, err := run(ctx, defaultCmdTimeout, "ps", "-Ao", "pid,ppid,user,comm,args")
	if err != nil {
		return nil, err
	}
	return netparse.ParsePS(out), nil
}

func (d *darwinCollector) Listeners(ctx context.Context) ([]model.Listener, error) {
	if !have("lsof") {
		return nil, errors.New("lsof not available")
	}
	out, err := run(ctx, defaultCmdTimeout, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
	if err != nil {
		// lsof exits 1 when it finds nothing; that is not an error for us.
		var ce *CmdError
		if errors.As(err, &ce) && ce.Stderr == "" {
			return nil, nil
		}
		return nil, err
	}
	return netparse.ParseLsofListeners(out), nil
}

func (d *darwinCollector) ProcessSockets(ctx context.Context, pid int) ([]model.Socket, error) {
	if !have("lsof") {
		return nil, errors.New("lsof not available")
	}
	out, err := run(ctx, defaultCmdTimeout, "lsof", "-Pan", "-p", strconv.Itoa(pid), "-i")
	if err != nil {
		var ce *CmdError
		if errors.As(err, &ce) && ce.Stderr == "" {
			return nil, nil
		}
		return nil, err
	}
	all := netparse.ParseLsofSockets(out)
	if !netparse.LsofScopedToPID(all, pid) {
		// macOS lsof cannot inspect a root-owned process for a non-root caller
		// and falls back to dumping every socket it can see. Returning that
		// unfiltered would silently produce a wrong answer.
		return nil, fmt.Errorf("lsof could not scope to pid %d (root-owned process? run with sudo)", pid)
	}
	return netparse.FilterSocketsByPID(all, pid), nil
}

func (d *darwinCollector) PIDsByName(ctx context.Context, name string) ([]int, error) {
	out, err := run(ctx, defaultCmdTimeout, "ps", "-Ao", "pid,ppid,user,comm,args")
	if err != nil {
		return nil, err
	}
	return netparse.MatchProcs(netparse.ParsePSAll(out), name), nil
}

func (d *darwinCollector) SystemResolve(ctx context.Context, host string) ([]string, error) {
	// dscacheutil goes through mDNSResponder, i.e. exactly the path an ordinary
	// macOS application takes. It is far more faithful than Go's own resolver,
	// which on macOS with CGO_ENABLED=0 falls back to /etc/resolv.conf.
	if have("dscacheutil") {
		out, err := run(ctx, defaultCmdTimeout, "dscacheutil", "-q", "host", "-a", "name", host)
		if err == nil {
			if ips := darwinparse.ParseDscacheutilHost(out); len(ips) > 0 {
				return ips, nil
			}
		}
	}
	return goLookup(ctx, host)
}

func (d *darwinCollector) NetworkServices(ctx context.Context) []string {
	if !have("networksetup") {
		return nil
	}
	out, err := run(ctx, defaultCmdTimeout, "networksetup", "-listallnetworkservices")
	if err != nil {
		return nil
	}
	return darwinparse.ParseNetworkServices(out)
}

func goLookup(ctx context.Context, host string) ([]string, error) {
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
