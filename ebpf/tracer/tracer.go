// Package tracer loads the observation programs and attaches them.
package tracer

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"

	"github.com/Triple-Z/netpath-doctor/ebpf/bpf"
)

// Programs maps every tracepoint to the program attached to it.
var Programs = map[string]string{
	"inet_sock_set_state": "npd_state",
	"kfree_skb":           "npd_drop",
	"net_dev_start_xmit":  "npd_xmit",
	"netif_receive_skb":   "npd_receive",
}

// AllHooks is the stable order used for output.
var AllHooks = []string{"inet_sock_set_state", "kfree_skb", "net_dev_start_xmit", "netif_receive_skb"}

// Config selects what is attached and filtered.
type Config struct {
	Hooks     []string
	NetNS     uint32
	Port      uint16
	WakeBytes uint32 // 0 wakes the reader for every event
	RingBytes uint32
	// Reasons limits kfree_skb to these names (without SKB_DROP_REASON_).
	Reasons []string
	// License overrides the kernel-visible license; tests only.
	License string
}

// Tracer owns the loaded objects. Everything is held by file descriptors only.
type Tracer struct {
	Coll        *ebpf.Collection
	links       []link.Link
	reasonNames map[uint32]string
}

// DropReasons reads the running kernel's enum: its values are not stable.
func DropReasons() (map[uint32]string, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, err
	}
	var e *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &e); err != nil {
		return nil, err
	}
	out := map[uint32]string{}
	for _, v := range e.Values {
		out[uint32(v.Value)] = strings.TrimPrefix(v.Name, "SKB_DROP_REASON_")
	}
	return out, nil
}

// Open loads and attaches the requested hooks.
func Open(cfg Config) (*Tracer, error) {
	spec, err := bpf.LoadKtrace()
	if err != nil {
		return nil, err
	}
	t := &Tracer{}
	if t.reasonNames, err = DropReasons(); err != nil {
		return nil, fmt.Errorf("drop reasons: %w", err)
	}
	keep := map[string]bool{}
	for _, h := range cfg.Hooks {
		if Programs[h] == "" {
			return nil, fmt.Errorf("unknown hook %q", h)
		}
		keep[Programs[h]] = true
	}
	for name, p := range spec.Programs {
		if !keep[name] {
			delete(spec.Programs, name)
			continue
		}
		if p.Type != ebpf.Tracing || p.AttachType != ebpf.AttachTraceRawTp {
			return nil, fmt.Errorf("%s: refusing program type %v/%v", name, p.Type, p.AttachType)
		}
		if cfg.License != "" {
			p.License = cfg.License
		}
	}
	if cfg.RingBytes != 0 {
		spec.Maps["npd_events"].MaxEntries = cfg.RingBytes
	}
	var mask [4]uint64
	found := 0
	for v, n := range t.reasonNames {
		for _, want := range cfg.Reasons {
			if n == want && v < 256 {
				mask[v/64] |= 1 << (v % 64)
				found++
			}
		}
	}
	if found != len(cfg.Reasons) {
		return nil, fmt.Errorf("kernel knows only %d of %v", found, cfg.Reasons)
	}
	for name, v := range map[string]any{
		"want_netns": cfg.NetNS, "want_port": cfg.Port,
		"wake_bytes": cfg.WakeBytes, "reason_mask": mask,
	} {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if t.Coll, err = ebpf.NewCollection(spec); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	for _, h := range cfg.Hooks {
		l, err := link.AttachTracing(link.TracingOptions{Program: t.Coll.Programs[Programs[h]]})
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("attach %s: %w", h, err)
		}
		t.links = append(t.links, l)
	}
	return t, nil
}

// Reason names a drop reason of the running kernel.
func (t *Tracer) Reason(v uint32) string {
	if n, ok := t.reasonNames[v]; ok {
		return n
	}
	return fmt.Sprintf("UNKNOWN_%d", v)
}

// Lost sums events that did not fit into the ring buffer.
func (t *Tracer) Lost() (uint64, error) {
	var per []uint64
	if err := t.Coll.Maps["npd_lost"].Lookup(uint32(0), &per); err != nil {
		return 0, err
	}
	var n uint64
	for _, v := range per {
		n += v
	}
	return n, nil
}

// Close detaches and unloads everything.
func (t *Tracer) Close() error {
	var errs []error
	for _, l := range t.links {
		errs = append(errs, l.Close())
	}
	if t.Coll != nil {
		t.Coll.Close()
	}
	return errors.Join(errs...)
}
