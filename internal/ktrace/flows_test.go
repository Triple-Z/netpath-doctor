package ktrace

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

const (
	client = "192.168.1.10:51514"
	server = "203.0.113.9:22"
	ms     = int64(1e6)
)

func ifname(i int) string {
	return map[int]string{2: "eth0", 3: "tun0", 4: "bond0"}[i]
}

func open(conn, cookie uint64, dst string) Event {
	return Event{Kind: KindState, TS: 1000 * ms, Conn: conn, Cookie: cookie, PID: 42, Comm: "app",
		Old: StateClose, New: StateSynSent, Src: "192.168.1.10:0", Dst: dst, SameNetNS: true}
}

func packet(kind string, conn uint64, flags, ifindex int) Event {
	e := Event{Kind: kind, TS: 1001 * ms, Conn: conn, Flags: flags, IfIndex: ifindex, Src: client, Dst: server}
	if kind == KindRX {
		e.Src, e.Dst = server, client
	}
	return e
}

func state(conn uint64, old, new, errno, retrans int, at int64) Event {
	return Event{Kind: KindState, TS: at * ms, Conn: conn, Old: old, New: new, Errno: errno, Retrans: retrans,
		Src: "0.0.0.0:0", Dst: server}
}

func capture(events ...Event) Capture {
	return Capture{Features: Features, Events: events, End: 9000 * ms, WindowMs: 8000}
}

func one(t *testing.T, c Capture) model.KernelFlow {
	t.Helper()
	kt := Report(c, []Attempt{{Cookie: 7, Mode: "direct", Requested: server}}, ifname)
	if len(kt.Flows) != 1 {
		t.Fatalf("flows = %+v", kt.Flows)
	}
	return kt.Flows[0]
}

func TestReportHandshake(t *testing.T) {
	est := state(1, StateSynSent, StateEstablished, 0, 0, 1002)
	est.Src = client
	f := one(t, capture(open(1, 7, server), packet(KindTX, 1, FlagSYN, 2),
		packet(KindRX, 1, FlagSYN|FlagACK, 2), est, state(1, 4, StateClose, 0, 0, 1010)))
	want := model.KernelFlow{ID: 1, Scope: ModeProbe, Mode: "direct", PID: 42, Command: "app",
		RequestedAddr: server, LocalAddr: client, RemoteAddr: server, Outcome: OutcomeClosed,
		DurationMs: 10, SynSent: 1, EgressIface: "eth0", ReplyIface: "eth0", ReplySeen: true, ReplyIfIndex: 2,
		SameNetNS: true}
	if !reflect.DeepEqual(f, want) {
		t.Errorf("got  %+v\nwant %+v", f, want)
	}
}

// The event of the established state can be lost. A close that started in a
// state only a connection with a completed handshake can be in proves it, so
// the connection is not counted as one that never came up.
func TestReportEstablishedWithoutItsEvent(t *testing.T) {
	for _, old := range []int{StateEstablished, StateFinWait1, StateFinWait2, StateCloseWait, StateLastAck, StateClosing} {
		f := one(t, capture(open(1, 7, server), state(1, old, StateClose, 0, 3, 1010)))
		if f.Outcome != OutcomeClosed || Failed(f) || !Established(f) {
			t.Errorf("from %d: %+v", old, f)
		}
	}
	// From SYN_SENT the handshake never completed, whatever was retransmitted.
	f := one(t, capture(open(1, 7, server), state(1, StateSynSent, StateClose, 0, 3, 1010)))
	if f.Outcome != OutcomeTimeout || !Failed(f) {
		t.Errorf("from SYN_SENT: %+v", f)
	}
}

// Two connections that claim the same addresses make an answer impossible to
// tell apart, and what comes after the end of a connection belongs to another
// one that reuses its number.
func TestReportAmbiguousAndAfterClose(t *testing.T) {
	amb := Event{Kind: KindAmbiguous, TS: 1002 * ms, Conn: 1}
	f := one(t, capture(open(1, 7, server), amb, state(1, 2, StateClose, 0, 0, 1010)))
	if !f.Ambiguous || Failed(f) {
		t.Errorf("%+v", f)
	}
	// What the address index attributed before the addresses were claimed
	// twice may belong to the other connection: no fact of a packet is kept.
	drop := Event{Kind: KindDrop, TS: 1001 * ms, Conn: 1, Reason: "NETFILTER_DROP", IfIndex: 2, Dir: DirEgress,
		Src: client, Dst: server}
	f = one(t, capture(open(1, 7, server), packet(KindTX, 1, FlagSYN, 2), packet(KindRX, 1, FlagRST, 2),
		drop, amb, state(1, 2, StateClose, 0, 0, 1010)))
	if !f.Ambiguous || f.ReplySeen || f.ReplyIface != "" || f.ReplyIfIndex != 0 || f.Reset != "" || len(f.Drops) != 0 {
		t.Errorf("%+v", f)
	}
	// A late event must not change the connection any more.
	late := state(1, 4, StateClose, 0, 0, 1100)
	f = one(t, capture(open(1, 7, server), state(1, 2, StateClose, 0, 0, 1010),
		late, packet(KindRX, 1, FlagSYN|FlagACK, 2)))
	if f.Outcome != OutcomeAborted || f.ReplySeen || f.DurationMs != 10 {
		t.Errorf("%+v", f)
	}
}

// With events missing, a connection whose end was not seen is undecided.
func TestReportUnknownWhenIncomplete(t *testing.T) {
	c := capture(open(1, 7, server))
	if f := one(t, c); f.Outcome != OutcomeConnecting {
		t.Errorf("complete trace: %+v", f)
	}
	c.Lost = 1
	if f := one(t, c); f.Outcome != OutcomeUnknown || Failed(f) || Established(f) {
		t.Errorf("incomplete trace: %+v", f)
	}
}

// An answer whose device is gone was still seen.
func TestReportReplyWithoutName(t *testing.T) {
	kt := Report(capture(open(1, 7, server), packet(KindTX, 1, FlagSYN, 2), packet(KindRX, 1, FlagSYN|FlagACK, 9)),
		[]Attempt{{Cookie: 7, Mode: "direct", Requested: server}}, func(int) string { return "" })
	f := kt.Flows[0]
	if !f.ReplySeen || f.ReplyIface != "" || f.ReplyIfIndex != 9 {
		t.Errorf("%+v", f)
	}
}

func TestReportOutcomes(t *testing.T) {
	est := state(1, StateSynSent, StateEstablished, 0, 0, 1002)
	for _, tc := range []struct {
		name   string
		events []Event
		want   string
		failed bool
	}{
		{"still connecting", nil, OutcomeConnecting, false},
		{"open at the end", []Event{est}, OutcomeEstablished, false},
		{"reset later", []Event{est, state(1, 1, StateClose, eCONNRESET, 0, 1100)}, OutcomeReset, false},
		{"refused", []Event{state(1, 2, StateClose, eCONNREFUSED, 0, 1001)}, OutcomeRefused, true},
		{"kernel timeout", []Event{state(1, 2, StateClose, eTIMEDOUT, 6, 9000)}, OutcomeTimeout, true},
		{"application timeout", []Event{state(1, 2, StateClose, 0, 3, 9000)}, OutcomeTimeout, true},
		{"loser of a dual-stack race", []Event{state(1, 2, StateClose, 0, 0, 1300)}, OutcomeAborted, false},
		{"no route", []Event{state(1, 2, StateClose, eHOSTUNREACH, 0, 4000)}, OutcomeUnreachable, true},
		{"other error", []Event{state(1, 2, StateClose, 1, 0, 1001)}, OutcomeFailed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := one(t, capture(append([]Event{open(1, 7, server)}, tc.events...)...))
			if f.Outcome != tc.want || Failed(f) != tc.failed {
				t.Errorf("outcome = %q failed = %v", f.Outcome, Failed(f))
			}
		})
	}
}

func TestReportDropsAndRetransmits(t *testing.T) {
	drop := Event{Kind: KindDrop, Conn: 1, Reason: "NETFILTER_DROP", Dir: DirEgress, Src: client, Dst: server}
	f := one(t, capture(open(1, 7, server), drop, drop, drop, state(1, 2, StateClose, 0, 2, 9000)))
	if want := []model.KernelDrop{{Reason: "NETFILTER_DROP", Direction: DirEgress, Count: 3}}; !reflect.DeepEqual(f.Drops, want) {
		t.Errorf("drops = %+v", f.Drops)
	}
	if f.SynSent != 0 || f.Retransmits != 2 || f.LocalAddr != client || f.EgressIface != "" {
		t.Errorf("flow = %+v", f)
	}
}

// A bond and its member both see the SYN: it was still sent once.
func TestReportStackedDevices(t *testing.T) {
	f := one(t, capture(open(1, 7, server), packet(KindTX, 1, FlagSYN, 4), packet(KindTX, 1, FlagSYN, 2)))
	if f.EgressIface != "bond0" || f.SynSent != 1 {
		t.Errorf("flow = %+v", f)
	}
}

func TestReportReset(t *testing.T) {
	f := one(t, capture(open(1, 7, server), packet(KindTX, 1, FlagSYN, 3), packet(KindRX, 1, FlagRST|FlagACK, 3),
		state(1, 2, StateClose, eCONNREFUSED, 0, 1002)))
	if f.Reset != ResetReceived || f.ReplyIface != "tun0" {
		t.Errorf("flow = %+v", f)
	}
}

func TestReportWireAddr(t *testing.T) {
	syn := packet(KindTX, 1, FlagSYN, 2)
	syn.Dst = "127.0.0.1:7892"
	if f := one(t, capture(open(1, 7, server), syn)); f.WireAddr != "127.0.0.1:7892" || f.RemoteAddr != server {
		t.Errorf("flow = %+v", f)
	}
}

func TestReportMappedAddresses(t *testing.T) {
	kt := Report(Capture{Features: WantedFeatures(ModeWatch), Events: []Event{
		open(1, 0, "[::ffff:203.0.113.9]:443")}}, nil, ifname)
	if f := kt.Flows[0]; f.RemoteAddr != "203.0.113.9:443" || f.Scope != ModeWatch || f.WireAddr != "" {
		t.Errorf("flow = %+v", f)
	}
}

// Only the recorded probe sockets are reported in probe mode, and a connection
// whose first event was lost is not guessed at.
func TestReportIgnoresForeignConnections(t *testing.T) {
	c := capture(open(1, 7, server), open(2, 9, server), open(3, 0, server), packet(KindTX, 4, FlagSYN, 2))
	if kt := Report(c, []Attempt{{Cookie: 7}, {Cookie: 0}}, ifname); len(kt.Flows) != 1 {
		t.Errorf("flows = %+v", kt.Flows)
	}
}

// The kernel reuses socket memory quickly; every connection has its own number.
func TestReportManyShortConnections(t *testing.T) {
	var ev []Event
	for i := uint64(1); i <= 200; i++ {
		ev = append(ev, open(i, 0, "203.0.113.9:"+strconv.Itoa(int(i))), state(i, 2, 1, 0, 0, 1001), state(i, 1, 7, 0, 0, 1002))
	}
	kt := Report(Capture{Features: WantedFeatures(ModeWatch), Events: ev}, nil, ifname)
	if len(kt.Flows) != 200 || kt.Flows[199].ID != 200 || kt.Flows[199].Outcome != OutcomeClosed {
		t.Errorf("%d flows", len(kt.Flows))
	}
}

func TestReportStatus(t *testing.T) {
	for _, tc := range []struct {
		name          string
		c             Capture
		status        string
		state, device bool // absence provable for these features
	}{
		{"clean", Capture{Features: Features}, StatusOK, true, true},
		{"lost events", Capture{Features: Features, Lost: 1}, StatusOK, false, false},
		{"unreadable packets", Capture{Features: Features, Unparsed: 2}, StatusOK, false, false},
		{"missing hook", Capture{Features: Features[:4], ReasonCode: ReasonKernelUnsupported}, StatusPartial, true, false},
		{"helper died", Capture{Features: Features, ReasonCode: ReasonHelperExited}, StatusPartial, false, false},
		{"helper hung", Capture{Features: Features, ReasonCode: ReasonTimeout}, StatusPartial, false, false},
		{"some processes skipped", Capture{Features: Features, ReasonCode: ReasonNoPermission}, StatusPartial, false, false},
		{"never started", Capture{ReasonCode: ReasonLockdown}, StatusUnavailable, false, false},
	} {
		kt := Report(tc.c, nil, ifname)
		if kt.Status != tc.status || CanProveAbsence(kt, FeatureTCPState) != tc.state || CanProveAbsence(kt, FeatureDevicePath) != tc.device {
			t.Errorf("%s: %+v state=%v device=%v", tc.name, kt, CanProveAbsence(kt, FeatureTCPState), CanProveAbsence(kt, FeatureDevicePath))
		}
	}
	if CanProveAbsence(nil) {
		t.Error("no trace proves nothing")
	}
}

func TestKnownReason(t *testing.T) {
	if KnownReason(ReasonLockdown) != ReasonLockdown || KnownReason("alice-laptop") != ReasonLoadFailed {
		t.Error("reason codes must stay an enum")
	}
}

func TestMessageRoundTrip(t *testing.T) {
	in := Message{Type: TypeEvent, Event: &Event{Kind: KindTX, TS: 1, Conn: 2, Src: client, Dst: server, Flags: FlagSYN, IfIndex: 2}}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Message
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Errorf("%s -> %+v %v", b, out, err)
	}
}
