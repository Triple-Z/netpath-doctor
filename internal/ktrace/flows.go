package ktrace

import (
	"net/netip"
	"sort"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// Linux errno values that end up in sk_err. They are spelled out because this
// package also builds on platforms whose syscall constants differ.
const (
	ePIPE        = 32
	eNETUNREACH  = 101
	eCONNRESET   = 104
	eTIMEDOUT    = 110
	eCONNREFUSED = 111
	eHOSTUNREACH = 113
)

// Attempt is one connect() of our own TCP probes, recorded right before the
// call. The socket cookie ties it to the kernel's view of the same socket.
type Attempt struct {
	Cookie    uint64
	Mode      string // direct | proxy
	Requested string // the literal ip:port that was dialled
}

// Report turns a capture into the report section.
//
// attempts is non-nil in probe mode, where every connection that is not one of
// them is ignored. ifname resolves an interface index; it returns "" when the
// interface is gone.
func Report(c Capture, attempts []Attempt, ifname func(int) string) *model.KernelTrace {
	kt := &model.KernelTrace{
		Status:          StatusOK,
		ReasonCode:      c.ReasonCode,
		Err:             c.Err,
		Features:        c.Features,
		LostEvents:      c.Lost,
		UnparsedPackets: c.Unparsed,
		WindowMs:        c.WindowMs,
	}
	switch {
	case len(c.Features) == 0:
		kt.Status = StatusUnavailable
		return kt
	case c.ReasonCode != "":
		kt.Status = StatusPartial
	}
	scope := ModeWatch
	if attempts != nil {
		scope = ModeProbe
	}

	byConn := map[uint64]*flow{}
	var order []*flow
	end := c.End
	for i := range c.Events {
		e := &c.Events[i]
		end = max(end, e.TS)
		if e.Kind == KindState && e.New == StateSynSent {
			f := &flow{start: e.TS, KernelFlow: model.KernelFlow{
				Scope: scope, PID: e.PID, Command: e.Comm,
				LocalAddr: endpoint(e.Src), RemoteAddr: endpoint(e.Dst),
				SameNetNS: e.SameNetNS,
			}}
			if attempts != nil {
				a := findAttempt(attempts, e.Cookie)
				if a == nil {
					continue
				}
				f.Mode, f.RequestedAddr = a.Mode, a.Requested
			}
			byConn[e.Conn] = f
			order = append(order, f)
			continue
		}
		// Without its opening event a connection cannot be attributed.
		if f := byConn[e.Conn]; f != nil {
			f.add(e, ifname)
		}
	}
	for i, f := range order {
		f.ID = i + 1
		kt.Flows = append(kt.Flows, f.finish(end, c.Lost > 0))
	}
	return kt
}

func findAttempt(list []Attempt, cookie uint64) *Attempt {
	for i := range list {
		if cookie != 0 && list[i].Cookie == cookie {
			return &list[i]
		}
	}
	return nil
}

type flow struct {
	model.KernelFlow
	start, established, closed int64
	errno                      int
	egress                     int // interface index of the first SYN
	wireDst                    string
	// wasEstablished is set by a close that started in a state only a
	// connection with a completed handshake can be in: the event of the
	// established state itself may be missing.
	wasEstablished bool
}

func (f *flow) add(e *Event, ifname func(int) string) {
	// The connection has ended: whatever comes now belongs to another one
	// that reuses its number.
	if f.closed != 0 && e.Kind != KindAmbiguous {
		return
	}
	f.Retransmits = max(f.Retransmits, e.Retrans)
	switch e.Kind {
	case KindAmbiguous:
		f.Ambiguous = true
	case KindState:
		// The source port is only chosen after SYN_SENT and gone again at
		// CLOSE, so it comes from the handshake or from a packet.
		if a := endpoint(e.Src); hasPort(a) {
			f.LocalAddr = a
		}
		switch e.New {
		case StateEstablished:
			f.established = e.TS
		case StateClose:
			f.closed, f.errno = e.TS, e.Errno
			f.wasEstablished = f.wasEstablished || HandshakeDone(e.Old)
		}
	case KindTX:
		switch {
		case e.Flags&FlagRST != 0:
			if f.Reset == "" {
				f.Reset = ResetSent
			}
		case e.Flags&FlagSYN != 0:
			// Stacked devices (bond, VLAN, bridge) see the same packet again.
			// The first one is what the routing decision picked.
			if f.egress == 0 {
				f.egress = e.IfIndex
				f.EgressIface = ifname(e.IfIndex)
				f.wireDst = endpoint(e.Dst)
			}
			if e.IfIndex == f.egress {
				f.SynSent++
			}
			if !hasPort(f.LocalAddr) {
				f.LocalAddr = endpoint(e.Src)
			}
		}
	case KindRX:
		// An answer was seen on a device, whether or not its name can still be
		// resolved when the report is written.
		f.ReplySeen, f.ReplyIfIndex = true, e.IfIndex
		switch {
		case e.Flags&FlagRST != 0:
			f.Reset = ResetReceived
			f.ReplyIface = ifname(e.IfIndex)
		case e.Flags&FlagSYN != 0 && f.Reset != ResetReceived:
			f.ReplyIface = ifname(e.IfIndex)
		}
	case KindDrop:
		if !hasPort(f.LocalAddr) && e.Dir == DirEgress {
			f.LocalAddr = endpoint(e.Src)
		}
		name := ""
		if e.IfIndex != 0 {
			name = ifname(e.IfIndex)
		}
		for i := range f.Drops {
			d := &f.Drops[i]
			if d.Reason == e.Reason && d.Iface == name && d.Direction == e.Dir {
				d.Count++
				return
			}
		}
		f.Drops = append(f.Drops, model.KernelDrop{Reason: e.Reason, Iface: name, Direction: e.Dir, Count: 1})
	}
}

func (f *flow) finish(end int64, incomplete bool) model.KernelFlow {
	if f.closed != 0 {
		end = f.closed
	}
	f.DurationMs = float64(end-f.start) / 1e6
	f.Outcome = f.outcome(incomplete)
	if f.wireDst != "" && f.wireDst != f.RemoteAddr {
		f.WireAddr = f.wireDst
	}
	if f.Ambiguous {
		// Two connections claim these addresses, so what the address index
		// attributed may belong to the other one. No fact of a packet is
		// kept: the report says that the addresses are claimed twice, and
		// nothing else about the packets.
		f.ReplySeen, f.ReplyIface, f.ReplyIfIndex = false, "", 0
		if f.Reset == ResetReceived {
			f.Reset = ""
		}
		f.Drops = nil
	}
	sort.SliceStable(f.Drops, func(i, j int) bool { return f.Drops[i].Count > f.Drops[j].Count })
	return f.KernelFlow
}

// Outcomes of a connection.
const (
	OutcomeEstablished = "established" // still open when the trace ended
	OutcomeClosed      = "closed"      // established, then closed normally
	OutcomeReset       = "reset"       // established, then reset or timed out
	OutcomeRefused     = "refused"
	OutcomeTimeout     = "timeout" // unanswered although the SYN was repeated
	OutcomeUnreachable = "unreachable"
	OutcomeAborted     = "aborted" // given up before the first retransmission
	OutcomeFailed      = "failed"
	OutcomeConnecting  = "connecting" // undecided when the trace ended
	OutcomeUnknown     = "unknown"    // undecided, and events are missing
)

// Values of KernelFlow.Reset.
const (
	ResetReceived = "received"
	ResetSent     = "sent"
)

func (f *flow) outcome(incomplete bool) string {
	if f.established != 0 || f.wasEstablished {
		switch {
		case f.closed == 0:
			return OutcomeEstablished
		case f.errno == eCONNRESET || f.errno == ePIPE || f.errno == eTIMEDOUT:
			return OutcomeReset
		}
		return OutcomeClosed
	}
	if f.closed == 0 {
		// The end of the connection may be among the missing events.
		if incomplete {
			return OutcomeUnknown
		}
		return OutcomeConnecting
	}
	switch f.errno {
	case eCONNREFUSED, eCONNRESET:
		return OutcomeRefused
	case eTIMEDOUT:
		return OutcomeTimeout
	case eHOSTUNREACH, eNETUNREACH:
		return OutcomeUnreachable
	case 0:
		// The application closed the socket. One that waited through a
		// retransmission got no answer; an earlier close is what the loser of
		// an IPv4/IPv6 race looks like.
		if f.Retransmits > 0 {
			return OutcomeTimeout
		}
		return OutcomeAborted
	}
	return OutcomeFailed
}

// Failed reports whether a connection was never established for a reason other
// than the application changing its mind.
func Failed(f model.KernelFlow) bool {
	switch f.Outcome {
	case OutcomeRefused, OutcomeTimeout, OutcomeUnreachable, OutcomeFailed:
		return true
	}
	return false
}

// Established reports whether the handshake of a connection completed.
func Established(f model.KernelFlow) bool {
	switch f.Outcome {
	case OutcomeEstablished, OutcomeClosed, OutcomeReset:
		return true
	}
	return false
}

// CanProveAbsence reports whether "we did not see X" may be used as evidence:
// nothing was lost, every packet could be read, the helper ran to its regular
// end and every feature the claim depends on was attached all the time.
func CanProveAbsence(kt *model.KernelTrace, features ...string) bool {
	if kt == nil || kt.LostEvents != 0 || kt.UnparsedPackets != 0 {
		return false
	}
	switch kt.Status {
	case StatusOK:
	case StatusPartial:
		// Only missing hooks leave the remaining features trustworthy.
		if kt.ReasonCode != ReasonKernelUnsupported && kt.ReasonCode != ReasonLoadFailed {
			return false
		}
	default:
		return false
	}
	for _, want := range features {
		found := false
		for _, have := range kt.Features {
			found = found || have == want
		}
		if !found {
			return false
		}
	}
	return true
}

// endpoint normalises "ip:port": sockets that speak IPv4 through an IPv6
// descriptor are shown as what is on the wire.
func endpoint(s string) string {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return ""
	}
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()).String()
}

func hasPort(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && ap.Port() != 0
}
