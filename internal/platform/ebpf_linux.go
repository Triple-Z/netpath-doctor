//go:build linux

package platform

import (
	"context"

	"github.com/Triple-Z/netpath-doctor/internal/parse/linuxparse"
)

// linuxEBPF is the v0.1 stub for the v0.2 eBPF collector. It exists so that the
// extension point is real and compile-checked on the target platform, while
// keeping v0.1 free of any kernel-headers / cgo build dependency.
type linuxEBPF struct{}

// NewEBPF returns the eBPF collector for this platform.
func NewEBPF() EBPFCollector { return &linuxEBPF{} }

func (e *linuxEBPF) Available() bool { return false }

func (e *linuxEBPF) Attach(context.Context) error { return ErrEBPFNotImplemented }

func (e *linuxEBPF) Flows(context.Context, int) ([]Flow, error) { return nil, ErrEBPFNotImplemented }

func (e *linuxEBPF) Close() error { return nil }

// PolicyRules exposes `ip rule list` through the eBPF extension point file so
// that callers on Linux can ask for policy-routing state without a type
// assertion on the collector.
func PolicyRules(ctx context.Context, c Collector) []linuxparse.IPRule {
	lc, ok := c.(*linuxCollector)
	if !ok {
		return nil
	}
	return lc.IPRules(ctx)
}
