//go:build !darwin && !linux

package platform

import (
	"context"
	"errors"
	"net"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// unsupportedCollector keeps the CLI compiling on platforms we have not
// implemented yet (Windows, BSD). v0.1 targets macOS first and Linux second.
type unsupportedCollector struct{}

// New returns a collector that reports "unsupported" for every OS query. The
// application-layer probes (internal/probe) still work, so a Windows user
// still gets DNS/TCP/TLS/HTTP diagnosis.
func New() Collector { return &unsupportedCollector{} }

var errUnsupported = errors.New("platform collector is not implemented for this OS (v0.1 supports darwin and linux)")

func (u *unsupportedCollector) Name() string { return "unsupported" }

func (u *unsupportedCollector) DNSConfig(context.Context) (*model.DNSConfig, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) SystemProxy(context.Context) (*model.SystemProxy, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) RouteTo(context.Context, net.IP) (*model.Route, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) Interfaces(context.Context) ([]model.Interface, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) Interface(context.Context, string) (*model.Interface, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) RouteTable(context.Context) ([]RouteTableEntry, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) Agents(context.Context) ([]model.Agent, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) Listeners(context.Context) ([]model.Listener, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) ProcessSockets(context.Context, int) ([]model.Socket, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) PIDsByName(context.Context, string) ([]int, error) {
	return nil, errUnsupported
}
func (u *unsupportedCollector) SystemResolve(ctx context.Context, host string) ([]string, error) {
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
func (u *unsupportedCollector) NetworkServices(context.Context) []string { return nil }
