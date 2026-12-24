// Command t0trace is the throwaway helper of the T0 experiment. It attaches the
// requested hooks, prints one JSON object per line and leaves nothing behind.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/ebpf/bpf"
	"github.com/Triple-Z/netpath-doctor/ebpf/tracer"
)

// Line is one line of output.
type Line struct {
	Type    string            `json:"type"` // ready | event | summary | error
	Error   string            `json:"error,omitempty"`
	Kind    string            `json:"kind,omitempty"`
	Sock    uint64            `json:"sock,omitempty"` // per-run serial, never a pointer
	TGID    uint32            `json:"tgid,omitempty"`
	Comm    string            `json:"comm,omitempty"`
	IfIndex uint32            `json:"ifindex,omitempty"`
	NetNS   uint32            `json:"netns,omitempty"`
	Reason  string            `json:"reason,omitempty"`
	Src     string            `json:"src,omitempty"`
	Dst     string            `json:"dst,omitempty"`
	Flags   uint8             `json:"flags,omitempty"`
	Old     uint8             `json:"old,omitempty"`
	New     uint8             `json:"new,omitempty"`
	Events  uint64            `json:"events,omitempty"`
	Lost    uint64            `json:"lost"`
	Runs    map[string]uint64 `json:"runs,omitempty"`
	RunNs   map[string]uint64 `json:"run_ns,omitempty"`
}

var kinds = map[uint32]string{1: "state", 2: "drop", 3: "tx", 4: "rx"}

func main() {
	hooks := flag.String("hooks", strings.Join(tracer.AllHooks, ","), "tracepoints")
	netns := flag.Uint("netns", 0, "network namespace inode")
	port := flag.Uint("port", 0, "TCP port")
	wake := flag.Uint("wake-bytes", 64*1024, "buffered bytes that wake the reader; 0 wakes per event")
	ring := flag.Uint("ring", 0, "ring buffer bytes")
	reasons := flag.String("reasons", "NETFILTER_DROP,IP_RPFILTER", "drop reasons")
	license := flag.String("license", "", "override license (test only)")
	limit := flag.Duration("limit", time.Minute, "hard time limit")
	noRead := flag.Bool("no-read", false, "never drain the ring buffer (test only)")
	quiet := flag.Bool("quiet", false, "count events without printing them")
	stats := flag.Bool("stats", false, "enable kernel run-time statistics")
	flag.Parse()

	out := json.NewEncoder(os.Stdout)
	fail := func(err error) {
		msg := err.Error()
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) && len(ve.Log) > 0 {
			msg += " | " + strings.Join(ve.Log[max(0, len(ve.Log)-12):], " | ")
		}
		_ = out.Encode(Line{Type: "error", Error: msg})
		os.Exit(1)
	}
	if *stats {
		c, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
		if err != nil {
			fail(err)
		}
		defer c.Close()
	}
	tr, err := tracer.Open(tracer.Config{
		Hooks: strings.Split(*hooks, ","), NetNS: uint32(*netns), Port: uint16(*port),
		WakeBytes: uint32(*wake), RingBytes: uint32(*ring), License: *license,
		Reasons: strings.Split(*reasons, ","),
	})
	if err != nil {
		fail(err)
	}
	defer tr.Close()
	rd, err := ringbuf.NewReader(tr.Coll.Maps["npd_events"])
	if err != nil {
		fail(err)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	eof := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, os.Stdin); close(eof) }()

	var events atomic.Uint64
	done := make(chan struct{})
	_ = out.Encode(Line{Type: "ready"})
	go func() {
		defer close(done)
		if *noRead {
			return
		}
		socks := map[uint64]uint64{}
		for {
			rd.SetDeadline(time.Now().Add(50 * time.Millisecond))
			rec, err := rd.Read()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
			if errors.Is(err, ringbuf.ErrFlushed) || errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return
			}
			events.Add(1)
			if *quiet {
				continue
			}
			var e bpf.KtraceEvent
			if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &e); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return
			}
			if e.Sk != 0 && socks[e.Sk] == 0 {
				socks[e.Sk] = uint64(len(socks) + 1)
			}
			l := Line{Type: "event", Kind: kinds[e.Kind], Sock: socks[e.Sk], TGID: e.Tgid,
				Comm: string(bytes.TrimRight(e.Comm[:], "\x00")), IfIndex: e.Ifindex, NetNS: e.Netns,
				Src: addr(e.Family, e.Saddr, e.Sport), Dst: addr(e.Family, e.Daddr, e.Dport),
				Flags: e.TcpFlags, Old: e.Oldstate, New: e.Newstate}
			if l.Kind == "drop" {
				l.Reason = tr.Reason(e.Reason)
			}
			_ = out.Encode(l)
		}
	}()

	select {
	case <-stop:
	case <-eof:
	case <-time.After(*limit):
	}
	if !*noRead {
		_ = rd.Flush() // deliver what is already buffered
	}
	<-done
	sum := Line{Type: "summary", Events: events.Load(), Runs: map[string]uint64{}, RunNs: map[string]uint64{}}
	if sum.Lost, err = tr.Lost(); err != nil {
		fail(err)
	}
	if *stats {
		for h, name := range tracer.Programs {
			if p := tr.Coll.Programs[name]; p != nil {
				if s, err := p.Stats(); err == nil {
					sum.Runs[h], sum.RunNs[h] = s.RunCount, uint64(s.Runtime)
				}
			}
		}
	}
	_ = out.Encode(sum)
	rd.Close()
}

func addr(family uint8, a [16]uint8, port uint16) string {
	ip := netip.AddrFrom16(a)
	if family == 4 {
		ip = netip.AddrFrom4([4]byte(a[:4]))
	}
	return netip.AddrPortFrom(ip, port).String()
}
