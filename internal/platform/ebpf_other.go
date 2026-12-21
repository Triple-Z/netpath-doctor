//go:build !linux

package platform

import "context"

// otherEBPF is the stub used on every non-Linux platform.
type otherEBPF struct{}

// NewEBPF returns the eBPF collector for this platform.
func NewEBPF() EBPFCollector { return &otherEBPF{} }

func (e *otherEBPF) Available() bool { return false }

func (e *otherEBPF) Attach(context.Context) error { return ErrEBPFNotImplemented }

func (e *otherEBPF) Flows(context.Context, int) ([]Flow, error) { return nil, ErrEBPFNotImplemented }

func (e *otherEBPF) Close() error { return nil }
