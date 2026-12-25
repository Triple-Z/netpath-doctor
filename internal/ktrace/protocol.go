// Package ktrace is the contract between netpath-doctor and its optional,
// separately installed eBPF helper, plus the pure logic that turns the raw
// kernel events of the helper into connections.
//
// It only uses the standard library and carries no build tag, so everything
// here is unit-testable on any platform. The helper lives in its own Go module
// (ebpf/) and imports this package, which keeps the two sides on one definition.
//
// The stream is one JSON object per line on the stdout of the helper:
//
//	ready    every hook is attached; the probes may start
//	event    one kernel observation
//	summary  the last line of a clean run, with the number of lost events
//	error    the helper gave up; reason_code says why
//
// The helper stops when its stdin is closed. The stream is NOT redacted: it is
// only ever read by netpath-doctor, which redacts the finished report.
package ktrace

// ProtocolVersion changes whenever the meaning of a message changes. Both sides
// refuse to talk to another version.
const ProtocolVersion = 1

// Modes of the helper.
const (
	// ModeProbe follows the TCP probes of the parent process and may use the
	// per-packet hooks: it only ever runs for the short probe window.
	ModeProbe = "probe"
	// ModeWatch follows the connections of existing processes and only uses
	// the socket state hook.
	ModeWatch = "watch"
)

// Status of a trace.
const (
	StatusOK          = "ok"
	StatusPartial     = "partial"
	StatusUnavailable = "unavailable"
)

// Reason codes: why a trace is partial or unavailable.
const (
	ReasonNotLinux          = "not_linux"
	ReasonHelperNotFound    = "helper_not_found"
	ReasonHelperUntrusted   = "helper_untrusted"
	ReasonVersionMismatch   = "version_mismatch"
	ReasonNoPermission      = "no_permission"
	ReasonNoBTF             = "no_btf"
	ReasonKernelUnsupported = "kernel_unsupported"
	ReasonLockdown          = "lockdown"
	ReasonPIDNamespace      = "pid_namespace"
	ReasonProcessNotFound   = "process_not_found"
	ReasonLoadFailed        = "load_failed"
	ReasonTimeout           = "timeout"
	ReasonHelperExited      = "helper_exited"
)

// Reasons lists every reason code.
var Reasons = []string{
	ReasonNotLinux, ReasonHelperNotFound, ReasonHelperUntrusted,
	ReasonVersionMismatch, ReasonNoPermission, ReasonNoBTF,
	ReasonKernelUnsupported, ReasonLockdown, ReasonPIDNamespace,
	ReasonProcessNotFound, ReasonLoadFailed, ReasonTimeout, ReasonHelperExited,
}

// KnownReason maps anything the helper may send to a code of this program, so
// that the field stays an enum whatever is on the other end of the pipe.
func KnownReason(code string) string {
	for _, r := range Reasons {
		if r == code {
			return r
		}
	}
	return ReasonLoadFailed
}

// Features a trace can offer.
const (
	FeatureTCPState   = "tcp_state"
	FeatureRetransmit = "retransmit"
	FeatureReset      = "reset"
	FeatureDropReason = "drop_reason"
	FeatureDevicePath = "device_path"
)

// Features lists every feature in display order.
var Features = []string{FeatureTCPState, FeatureRetransmit, FeatureReset, FeatureDropReason, FeatureDevicePath}

// WantedFeatures returns what a mode asks for.
func WantedFeatures(mode string) []string {
	if mode == ModeProbe {
		return Features
	}
	return Features[:3]
}

// Message types.
const (
	TypeReady   = "ready"
	TypeEvent   = "event"
	TypeSummary = "summary"
	TypeError   = "error"
)

// Message is one line of the stream.
type Message struct {
	Type       string   `json:"type"`
	Protocol   int      `json:"protocol,omitempty"`
	Features   []string `json:"features,omitempty"`
	ReasonCode string   `json:"reason_code,omitempty"`
	Error      string   `json:"error,omitempty"`
	Event      *Event   `json:"event,omitempty"`
	// Lost counts the events that did not fit into the ring buffer.
	Lost int64 `json:"lost,omitempty"`
	// Unparsed counts the TCP packets the programs could not read.
	Unparsed int64 `json:"unparsed,omitempty"`
	// Now is the kernel clock at the end of the trace, in nanoseconds.
	Now int64 `json:"now,omitempty"`
}

// Event kinds.
const (
	KindState = "state" // a followed socket changed its TCP state
	KindTX    = "tx"    // a SYN or RST was handed to a network device
	KindRX    = "rx"    // a SYN-ACK or RST arrived on a network device
	KindDrop  = "drop"  // the kernel dropped a packet of the connection
	// KindAmbiguous says that two connections claim the addresses of this one,
	// so an answer cannot be told apart any more.
	KindAmbiguous = "ambiguous"
)

// Directions of a dropped packet.
const (
	DirEgress  = "egress"
	DirIngress = "ingress"
)

// TCP states and header flags used by the events (include/net/tcp_states.h).
const (
	StateEstablished = 1
	StateSynSent     = 2
	StateSynRecv     = 3
	StateFinWait1    = 4
	StateFinWait2    = 5
	StateTimeWait    = 6
	StateClose       = 7
	StateCloseWait   = 8
	StateLastAck     = 9
	StateListen      = 10
	StateClosing     = 11

	FlagSYN = 0x02
	FlagRST = 0x04
	FlagACK = 0x10
)

// HandshakeDone reports whether a state a socket was in proves that its
// handshake had completed. It is used when the event of the established state
// itself is missing.
func HandshakeDone(state int) bool {
	switch state {
	case StateEstablished, StateFinWait1, StateFinWait2, StateTimeWait,
		StateCloseWait, StateLastAck, StateClosing:
		return true
	}
	return false
}

// Event is one kernel observation. It carries no kernel address, no packet
// content and no command line.
type Event struct {
	Kind string `json:"kind"`
	// TS is the kernel monotonic clock in nanoseconds.
	TS int64 `json:"ts"`
	// Conn numbers the connections of one run. Socket addresses are reused by
	// the kernel all the time, so they would not identify a connection.
	Conn uint64 `json:"conn"`

	// Set on the state event that opens a connection.
	PID    int    `json:"pid,omitempty"`
	Comm   string `json:"comm,omitempty"`
	Cookie uint64 `json:"cookie,omitempty"` // SO_COOKIE, 0 when never generated
	// SameNetNS says whether the socket lives in the helper's own network
	// namespace.
	SameNetNS bool `json:"same_netns,omitempty"`

	Old     int `json:"old,omitempty"`
	New     int `json:"new,omitempty"`
	Errno   int `json:"errno,omitempty"`   // sk_err when the socket closed
	Retrans int `json:"retrans,omitempty"` // total retransmissions so far

	// Src and Dst are "ip:port". For packets they are the addresses on the wire.
	Src string `json:"src,omitempty"`
	Dst string `json:"dst,omitempty"`

	Flags   int    `json:"flags,omitempty"`
	IfIndex int    `json:"ifindex,omitempty"`
	Reason  string `json:"reason,omitempty"` // kernel name of the drop reason
	Dir     string `json:"dir,omitempty"`
}

// Capture is everything one run of the helper delivered.
type Capture struct {
	Features []string
	Events   []Event
	Lost     int64
	// Unparsed counts the TCP packets the programs could not read: an answer
	// or a drop may be missing from the events because of them.
	Unparsed int64
	End      int64 // kernel clock at the end, 0 without a summary
	WindowMs float64
	// ReasonCode and Err are empty after a clean run with every feature.
	ReasonCode string
	Err        string
}
