// Package platform is the OS abstraction layer of NetPath-Doctor.
//
// A Collector answers "what does this machine's network stack look like?"
// without ever mutating it. The darwin and linux implementations live in
// build-tagged files (collector_darwin.go / collector_linux.go) and are thin
// wrappers around the pure parsers in internal/parse/*, which is what keeps the
// whole tool testable and cross-compilable from a single host.
package platform

import (
	"context"
	"net"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// Collector is the OS-specific view of the network stack. Every method is
// read-only.
type Collector interface {
	// Name returns the implementation name, e.g. "darwin".
	Name() string

	// DNSConfig returns the system resolver chain.
	DNSConfig(ctx context.Context) (*model.DNSConfig, error)

	// SystemProxy returns the OS-level proxy configuration, if the OS has one.
	SystemProxy(ctx context.Context) (*model.SystemProxy, error)

	// RouteTo resolves the route that the kernel would pick for an address.
	RouteTo(ctx context.Context, ip net.IP) (*model.Route, error)

	// Interfaces lists every interface.
	Interfaces(ctx context.Context) ([]model.Interface, error)

	// Interface returns one interface by name.
	Interface(ctx context.Context, name string) (*model.Interface, error)

	// RouteTable returns the raw routing table entries (best effort).
	RouteTable(ctx context.Context) ([]RouteTableEntry, error)

	// Agents lists recognised network-manipulating daemons.
	Agents(ctx context.Context) ([]model.Agent, error)

	// Listeners lists listening sockets that we can attribute.
	Listeners(ctx context.Context) ([]model.Listener, error)

	// ProcessSockets lists the sockets owned by a PID.
	ProcessSockets(ctx context.Context, pid int) ([]model.Socket, error)

	// PIDsByName finds processes whose command line contains name.
	PIDsByName(ctx context.Context, name string) ([]int, error)

	// SystemResolve performs a name lookup through the OS resolver, which is
	// what an ordinary application would see.
	SystemResolve(ctx context.Context, host string) ([]string, error)

	// NetworkServices returns human readable service names (macOS) or
	// connection profile names (Linux); empty when the OS has no such concept.
	NetworkServices(ctx context.Context) []string
}

// RouteTableEntry is a normalised routing-table row.
type RouteTableEntry struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Flags       string `json:"flags,omitempty"`
	Interface   string `json:"interface,omitempty"`
	PrefixLen   int    `json:"prefix_len"`
	CatchAll    bool   `json:"catch_all"`
}
