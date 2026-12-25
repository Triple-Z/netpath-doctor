//go:build linux

package integration

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Triple-Z/netpath-doctor/ebpf/bpf"
	"github.com/Triple-Z/netpath-doctor/ebpf/internal/tracer"
	"github.com/Triple-Z/netpath-doctor/internal/diagnose"
	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/render"
)

// finalOutput carries the events of a scenario through the whole pipeline and
// returns the text and the JSON the tool would print.
func finalOutput(t *testing.T, events []ktrace.Event) (string, string, *model.KernelTrace) {
	t.Helper()
	seen := map[uint64]bool{}
	var attempts []ktrace.Attempt
	end := int64(0)
	for _, e := range events {
		if e.Cookie != 0 && !seen[e.Cookie] {
			seen[e.Cookie] = true
			attempts = append(attempts, ktrace.Attempt{Cookie: e.Cookie, Mode: "direct", Requested: serverIP + ":443"})
		}
		if e.TS > end {
			end = e.TS
		}
	}
	c := ktrace.Capture{Features: ktrace.Features, Events: events, End: end + int64(1e9), WindowMs: 8000}
	kt := ktrace.Report(c, attempts, func(int) string { return "a1" })
	r := &model.Report{Mode: "target", Lang: string(i18n.LangEN), KernelTrace: kt}
	r.Findings, r.Verdict = diagnose.Analyze(diagnose.Input{Report: r, Lang: i18n.LangEN})
	text := render.Render(r, diagnose.Attribution{}, render.Options{Lang: i18n.LangEN})
	jb, err := render.JSON(r, nil)
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	return text, string(jb), kt
}

// The record of the addresses claimed twice is full, and the entry of the
// index is claimed for removal while a connection registers: neither the
// record nor the entry can say that the addresses are claimed twice, so a
// later connection gets them alone and its answers are attributed.
func TestSupplementaryRecordFullAndClaimedEntry(t *testing.T) {
	l := newLab(t)
	srv := l.listener(l.b, serverIP, 7808) // nobody accepts: no second connection
	defer unix.Close(srv)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)
	record := tr.Collection().Maps["npd_ambiguous"]
	index := tr.Collection().Maps["npd_tuples"]
	var all []ktrace.Event

	// The record is full.
	filled := 0
	for i := 0; i < 4096; i++ {
		k := bpf.KtraceTuple{Family: 4, Sport: uint16(20000 + i), Dport: 9}
		copy(k.Saddr[:4], net.ParseIP("203.0.113.7").To4())
		copy(k.Daddr[:4], net.ParseIP("203.0.113.8").To4())
		if err := record.Put(k, uint64(1)); err != nil {
			break
		}
		filled++
	}
	t.Logf("the record of the ambiguous addresses holds %d entries", filled)

	// The entry of these addresses is on its way out: a read claimed it for
	// removal, which is the state the interleaving of a read and a
	// registration leaves behind.
	tuple := bpf.KtraceTuple{Family: 4, Sport: 40008, Dport: 7808}
	copy(tuple.Saddr[:4], net.ParseIP(clientIP).To4())
	copy(tuple.Daddr[:4], net.ParseIP(serverIP).To4())
	must(t, index.Put(tuple, bpf.KtraceIndex{Id: ^uint64(0), Sk: 0}))

	open := func() (int, ktrace.Event) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		must(t, err)
		must(t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
		must(t, unix.Bind(fd, &unix.SockaddrInet4{Port: 40008, Addr: [4]byte{198, 51, 100, 1}}))
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 7808, Addr: [4]byte{198, 51, 100, 2}}); err != unix.EINPROGRESS {
			t.Fatalf("connect: %v", err)
		}
		var syn ktrace.Event
		deadline := time.After(5 * time.Second)
		for syn.Kind == "" {
			select {
			case e := <-events:
				all = append(all, e)
				if e.Kind == ktrace.KindTX && e.Flags&ktrace.FlagSYN != 0 {
					syn = e
				}
			case <-deadline:
				t.Fatal("the SYN was not seen")
			}
		}
		return fd, syn
	}

	// A connection that claims these addresses meanwhile: it is marked, and
	// nothing is recorded, because neither the record nor the entry can say so.
	first, firstSyn := open()
	var ix bpf.KtraceIndex
	if err := index.Lookup(tuple, &ix); err == nil && ix.Id == firstSyn.Conn {
		t.Errorf("the entry of the index names connection %d", ix.Id)
	}

	// The read's removal follows, and the connection ends.
	must(t, index.Delete(tuple))
	must(t, unix.Close(first))
	time.Sleep(300 * time.Millisecond)
	for {
		select {
		case e := <-events:
			all = append(all, e)
		default:
			goto quiet
		}
	}
quiet:
	// Another connection uses the same addresses. They were claimed twice, so
	// it must not get them alone.
	second, syn := open()
	defer unix.Close(second)
	sendTCP(t, l, syn.Dst, syn.Src, 0x12, 0) // SYN-ACK

	deadline := time.After(700 * time.Millisecond)
	for {
		select {
		case e := <-events:
			all = append(all, e)
		case <-deadline:
			stop()
			text, jsonText, kt := finalOutput(t, all)
			t.Logf("flows: %+v", kt.Flows)
			t.Logf("text:\n%s", text)
			marked := false
			for _, f := range kt.Flows {
				if f.Ambiguous {
					marked = true
				}
				if f.ReplySeen && !f.Ambiguous {
					t.Errorf("connection %d shows an answer as its own although these addresses were claimed twice", f.ID)
				}
			}
			if !marked {
				t.Error("no connection was told that the addresses are claimed twice")
			}
			if strings.Contains(text, "reply via") && strings.Contains(jsonText, `"reply_seen": true`) {
				t.Error("the final output attributes an answer to a connection whose addresses were claimed twice")
			}
			return
		}
	}
}

// The entry of a connection is removed from the connection table by key, as a
// stale cleanup does when a newer connection already registered on the same
// socket: from then on that connection is not followed.
func TestSupplementaryConnectionEntryRemoved(t *testing.T) {
	l := newLab(t)
	srv := l.listener(l.b, serverIP, 7809) // nobody accepts
	defer unix.Close(srv)
	tr, err := tracer.Open(tracer.Config{Mode: ktrace.ModeProbe, PIDs: []int{os.Getpid()}})
	must(t, err)
	defer tr.Close()
	if m := tr.Missing(); m != nil {
		t.Fatalf("hooks are missing: %v (features %v)", m, tr.Features())
	}
	events, stop := eventsOf(tr)
	conns := tr.Collection().Maps["npd_conns"]
	var all []ktrace.Event

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	must(t, err)
	defer unix.Close(fd)
	must(t, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
	must(t, unix.Bind(fd, &unix.SockaddrInet4{Port: 40009, Addr: [4]byte{198, 51, 100, 1}}))
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 7809, Addr: [4]byte{198, 51, 100, 2}}); err != unix.EINPROGRESS {
		t.Fatalf("connect: %v", err)
	}
	var syn ktrace.Event
	deadline := time.After(5 * time.Second)
	for syn.Kind == "" {
		select {
		case e := <-events:
			all = append(all, e)
			if e.Kind == ktrace.KindTX && e.Flags&ktrace.FlagSYN != 0 {
				syn = e
			}
		case <-deadline:
			t.Fatal("the SYN was not seen")
		}
	}
	// Whatever the handshake itself produced is taken out of the way.
	quiet := time.After(400 * time.Millisecond)
	for done := false; !done; {
		select {
		case e := <-events:
			all = append(all, e)
		case <-quiet:
			done = true
		}
	}

	// A newer connection registers on the same socket, and the cleanup of the
	// older one removes the entry by key.
	key, c := entryOf(t, tr, syn.Conn)
	c.Id += 1000
	must(t, conns.Put(key, c))
	must(t, conns.Delete(key))
	mark := len(all)

	// An answer that arrives now is not attributed any more.
	sendTCP(t, l, syn.Dst, syn.Src, 0x12, 0)
	deadline = time.After(700 * time.Millisecond)
	for {
		select {
		case e := <-events:
			all = append(all, e)
		case <-deadline:
			stop()
			rx := 0
			for _, e := range all[mark:] {
				if e.Kind == ktrace.KindRX {
					rx++
				}
			}
			text, _, kt := finalOutput(t, all)
			t.Logf("flows: %+v", kt.Flows)
			t.Logf("text:\n%s", text)
			if rx != 0 {
				t.Errorf("%d answers were attributed after the entry of the connection was removed", rx)
			}
			var still bpf.KtraceConn
			if err := conns.Lookup(key, &still); err == nil {
				t.Errorf("the entry of the connection is still there: %+v", still)
			}
			return
		}
	}
}
