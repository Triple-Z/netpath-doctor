//go:build linux

// Package tracer loads the observation programs, attaches them and decodes
// what they report. Everything is held by file descriptors only: nothing is
// pinned, so the kernel removes it all when the process ends, however it ends.
package tracer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/ebpf/bpf"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

// hook ties a program to the features that need it.
type hook struct {
	program  string
	features []string
}

var (
	stateHook = hook{"npd_state", []string{ktrace.FeatureTCPState, ktrace.FeatureRetransmit, ktrace.FeatureReset}}
	// probeHooks run per packet (or per dropped packet) and are only used for
	// the short window of the target mode.
	dropHook    = hook{"npd_drop", []string{ktrace.FeatureDropReason}}
	xmitHook    = hook{"npd_xmit", []string{ktrace.FeatureDevicePath}}
	receiveHook = hook{"npd_receive", []string{ktrace.FeatureDevicePath}}
)

// ignoredReasons do not mean that a packet was dropped: they also show up when
// one is freed after normal processing or together with its socket.
var ignoredReasons = []string{"NOT_DROPPED_YET", "CONSUMED", "NOT_SPECIFIED", "QUEUE_PURGE", "MAX"}

const (
	pollInterval = 50 * time.Millisecond
	wakeBytes    = 64 * 1024
)

// Config selects what is followed.
type Config struct {
	Mode string // ktrace.ModeProbe or ktrace.ModeWatch
	PIDs []int
	// Starts holds the start time of every PID as /proc/<pid>/stat shows it,
	// in clock ticks. A PID without one is followed without the check that it
	// is still the same process.
	Starts map[int]uint64
	UID    int // only sockets opened by this user; 0 means everybody
	// RingBytes overrides the size of the ring buffer; tests only.
	RingBytes uint32
}

// Tracer owns the loaded objects.
type Tracer struct {
	coll     *ebpf.Collection
	links    []link.Link
	reader   *ringbuf.Reader
	reasons  map[uint32]string
	features []string
	missing  error
}

// dropReasons reads the enum of the running kernel: its values are not stable.
func dropReasons() (map[uint32]string, error) {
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
		// SKB_NOT_DROPPED_YET and SKB_CONSUMED have the short prefix only.
		out[uint32(v.Value)] = strings.TrimPrefix(strings.TrimPrefix(v.Name, "SKB_"), "DROP_REASON_")
	}
	return out, nil
}

// Open loads and attaches the hooks of a mode. Hooks other than the socket
// state are optional: Missing says why one could not be used.
func Open(cfg Config) (*Tracer, error) {
	groups := [][]hook{{stateHook}}
	if cfg.Mode == ktrace.ModeProbe {
		groups = append(groups, []hook{dropHook}, []hook{xmitHook, receiveHook})
	}
	var t *Tracer
	missing, err := loadUsable(groups, func(g [][]hook) (err error) {
		if t != nil {
			t.Close()
		}
		t, err = open(cfg, g)
		return err
	})
	if err != nil {
		return nil, err
	}
	t.missing = missing
	return t, nil
}

// loadUsable calls load with every group of hooks or, if that fails, with the
// first group and those others that work. The last call to load is the one that
// counts; missing says why a group was left out.
func loadUsable(groups [][]hook, load func([][]hook) error) (missing, err error) {
	if err = load(groups); err == nil || len(groups) == 1 || permanent(err) {
		return nil, err
	}
	missing = err
	usable := groups[:1:1]
	for _, g := range groups[1:] {
		if err := load([][]hook{groups[0], g}); err != nil {
			missing = err
			continue
		}
		usable = append(usable, g)
	}
	return missing, load(usable)
}

// permanent errors are the same for every hook: the kernel refuses the
// operation itself. A program the verifier rejected carries the errno of the
// load as well and says nothing about the other programs, so it is not.
func permanent(err error) bool {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		return false
	}
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}

func open(cfg Config, groups [][]hook) (_ *Tracer, err error) {
	spec, err := bpf.LoadKtrace()
	if err != nil {
		return nil, err
	}
	t := &Tracer{}
	defer func() {
		if err != nil {
			t.Close()
		}
	}()
	var programs []string
	for _, g := range groups {
		for _, h := range g {
			programs = append(programs, h.program)
		}
		t.features = append(t.features, g[0].features...)
	}
	for name, p := range spec.Programs {
		if p.Type != ebpf.Tracing || p.AttachType != ebpf.AttachTraceRawTp {
			return nil, fmt.Errorf("%s: refusing program type %v/%v", name, p.Type, p.AttachType)
		}
		if !slices.Contains(programs, name) {
			delete(spec.Programs, name)
		}
	}
	var mask [4]uint64
	if slices.Contains(programs, dropHook.program) {
		if t.reasons, err = dropReasons(); err != nil {
			return nil, fmt.Errorf("drop reasons: %w", err)
		}
		for v, n := range t.reasons {
			if v < 256 && !slices.Contains(ignoredReasons, n) {
				mask[v/64] |= 1 << (v % 64)
			}
		}
	}
	if cfg.RingBytes != 0 {
		spec.Maps["npd_events"].MaxEntries = cfg.RingBytes
	}
	// The namespace of the calling thread. /proc/self is the thread group
	// leader, which may live somewhere else when a program moved a thread into
	// a namespace of its own.
	var st unix.Stat_t
	if err := unix.Stat("/proc/thread-self/ns/net", &st); err != nil {
		if err := unix.Stat("/proc/self/ns/net", &st); err != nil {
			return nil, fmt.Errorf("network namespace: %w", err)
		}
	}
	for name, v := range map[string]any{
		"own_netns": uint32(st.Ino), "only_uid": uint32(cfg.UID), "any_uid": cfg.UID == 0,
		"wake_bytes": uint32(wakeBytes), "reason_mask": mask,
	} {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if t.coll, err = ebpf.NewCollection(spec); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	for _, pid := range cfg.PIDs {
		if err := t.coll.Maps["npd_pids"].Put(uint32(pid), bpf.KtraceProc{Start: cfg.Starts[pid]}); err != nil {
			return nil, fmt.Errorf("pids: %w", err)
		}
	}
	if t.reader, err = ringbuf.NewReader(t.coll.Maps["npd_events"]); err != nil {
		return nil, fmt.Errorf("ring buffer: %w", err)
	}
	// The state hook goes last: a connection that is reported at all is then
	// covered by the packet hooks from its first packet on.
	slices.Reverse(programs)
	for _, name := range programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: t.coll.Programs[name]})
		if err != nil {
			return nil, fmt.Errorf("attach %s: %w", name, err)
		}
		t.links = append(t.links, l)
	}
	return t, nil
}

// Features lists what is really attached.
func (t *Tracer) Features() []string { return t.features }

// Missing is the reason why a wanted feature is not available, or nil.
func (t *Tracer) Missing() error { return t.missing }

// Collection exposes the kernel objects to the tests.
func (t *Tracer) Collection() *ebpf.Collection { return t.coll }

// Read delivers events until Detach was called and the buffer is empty. idle is
// called whenever there is nothing to deliver for a moment.
func (t *Tracer) Read(emit func(*ktrace.Event) error, idle func() error) error {
	for {
		// Batched wakeups leave a quiet buffer unannounced, so poll as well.
		t.reader.SetDeadline(time.Now().Add(pollInterval))
		rec, err := t.reader.Read()
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			if err := idle(); err != nil {
				return err
			}
			continue
		case errors.Is(err, ringbuf.ErrFlushed), errors.Is(err, ringbuf.ErrClosed):
			return nil
		case err != nil:
			return err
		}
		var raw bpf.KtraceEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			return err
		}
		if err := emit(t.decode(&raw)); err != nil {
			return err
		}
	}
}

// Detach stops the hooks and lets Read finish with what is still buffered.
func (t *Tracer) Detach() error {
	var errs []error
	for _, l := range t.links {
		errs = append(errs, l.Close())
	}
	t.links = nil
	return errors.Join(append(errs, t.reader.Flush())...)
}

// Lost counts events that did not fit into the ring buffer or the tables, and
// the times the kernel skipped a program because it was already running on that
// CPU. The latter may concern traffic of others, but nobody can tell.
func (t *Tracer) Lost() (int64, error) {
	var per []uint64
	if err := t.coll.Maps["npd_lost"].Lookup(uint32(0), &per); err != nil {
		return 0, err
	}
	var n int64
	for _, v := range per {
		n += int64(v)
	}
	for name, p := range t.coll.Programs {
		s, err := p.Stats()
		if err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		n += int64(s.RecursionMisses)
	}
	return n, nil
}

// Unparsed counts TCP packets the programs could not read: a fragment, a packet
// behind IPv6 extension headers, or one whose header was out of reach. Such a
// packet may have been the answer or the drop that is missing from the events,
// so "not seen" proves nothing while this is above zero.
func (t *Tracer) Unparsed() (int64, error) {
	var per []uint64
	if err := t.coll.Maps["npd_unparsed"].Lookup(uint32(0), &per); err != nil {
		return 0, err
	}
	var n int64
	for _, v := range per {
		n += int64(v)
	}
	return n, nil
}

// Unfollow stops following a process: it changed its identity or is gone.
func (t *Tracer) Unfollow(pid int) error {
	return t.coll.Maps["npd_pids"].Delete(uint32(pid))
}

// Close detaches and unloads everything.
func (t *Tracer) Close() {
	for _, l := range t.links {
		_ = l.Close()
	}
	if t.reader != nil {
		_ = t.reader.Close()
	}
	if t.coll != nil {
		t.coll.Close()
	}
}

var kinds = map[uint32]string{1: ktrace.KindState, 2: ktrace.KindDrop, 3: ktrace.KindTX, 4: ktrace.KindRX,
	5: ktrace.KindAmbiguous}

func (t *Tracer) decode(r *bpf.KtraceEvent) *ktrace.Event {
	e := &ktrace.Event{
		Kind: kinds[r.Kind], TS: int64(r.Ts), Conn: r.Conn, PID: int(r.Tgid), Cookie: r.Cookie,
		Comm: string(bytes.TrimRight(r.Comm[:], "\x00")), SameNetNS: r.SameNetns != 0,
		Old: int(r.Oldstate), New: int(r.Newstate), Errno: int(r.Err), Retrans: int(r.Retrans),
		Src: addr(r.Family, r.Saddr, r.Sport), Dst: addr(r.Family, r.Daddr, r.Dport),
		Flags: int(r.TcpFlags), IfIndex: int(r.Ifindex),
	}
	if e.Kind == ktrace.KindDrop {
		e.Dir = ktrace.DirEgress
		if r.Ingress != 0 {
			e.Dir = ktrace.DirIngress
		}
		e.Reason = t.reasons[r.Reason]
		if e.Reason == "" {
			e.Reason = fmt.Sprintf("UNKNOWN_%d", r.Reason)
		}
	}
	return e
}

func addr(family uint8, a [16]uint8, port uint16) string {
	ip := netip.AddrFrom16(a)
	if family == 4 {
		ip = netip.AddrFrom4([4]byte(a[:4]))
	}
	return netip.AddrPortFrom(ip, port).String()
}
