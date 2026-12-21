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
	"time"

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

// EBPFCollector is the v0.2 extension point.
//
// v0.1 ships the interface and a "not compiled in" stub on purpose: wiring
// cilium/ebpf into the MVP would make the binary require a kernel-headers build
// and would break `GOOS=linux go build ./...` on a machine without them. The
// interface exists so that v0.2 can add socket-level attribution (which process
// really owns a fake-IP connection, per-flow latency, retransmits) without
// touching the collector contract or the renderers.
type EBPFCollector interface {
	// Available reports whether eBPF tracing can be used on this host.
	Available() bool

	// Attach starts tracing. Implementations must be no-ops when unavailable.
	Attach(ctx context.Context) error

	// Flows returns the flows observed for a PID.
	Flows(ctx context.Context, pid int) ([]Flow, error)

	// Close detaches every program.
	Close() error
}

// Flow is a v0.2 eBPF observation.
type Flow struct {
	PID        int           `json:"pid"`
	LocalAddr  string        `json:"local_addr"`
	RemoteAddr string        `json:"remote_addr"`
	Bytes      int64         `json:"bytes"`
	RTT        time.Duration `json:"rtt"`
	Retrans    int           `json:"retransmits"`
}

// ErrEBPFNotImplemented is returned by the v0.1 stub.
var ErrEBPFNotImplemented = errEBPF{}

type errEBPF struct{}

func (errEBPF) Error() string {
	return "eBPF collector is not implemented in v0.1 (planned for v0.2)"
}
