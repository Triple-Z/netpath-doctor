// Package model holds the platform-neutral data structures that every layer of
// NetPath-Doctor produces and consumes. Keeping them here (instead of inside
// the darwin/linux collectors) is what makes the whole pipeline testable and
// renderable on any host.
package model

import "time"

// Severity ranks a finding.
type Severity string

const (
	SevCritical Severity = "critical"
	SevWarn     Severity = "warn"
	SevInfo     Severity = "info"
	SevOK       Severity = "ok"
)

// Finding is one actionable diagnosis conclusion.
type Finding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Action   string   `json:"action,omitempty"`
	Layer    string   `json:"layer,omitempty"`
}

// Target is the normalised user request.
type Target struct {
	Raw    string `json:"raw"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Scheme string `json:"scheme,omitempty"`
	Path   string `json:"path,omitempty"`
	IsIP   bool   `json:"is_ip"`
}

// EnvProxy captures proxy-related environment variables.
type EnvProxy struct {
	HTTPProxy  string   `json:"http_proxy,omitempty"`
	HTTPSProxy string   `json:"https_proxy,omitempty"`
	AllProxy   string   `json:"all_proxy,omitempty"`
	NoProxy    string   `json:"no_proxy,omitempty"`
	SetKeys    []string `json:"set_keys,omitempty"`
}

// Any reports whether a proxy is configured through the environment.
func (e EnvProxy) Any() bool {
	return e.HTTPProxy != "" || e.HTTPSProxy != "" || e.AllProxy != ""
}

// Effective returns the proxy URL that applies to a scheme, plus the env key it
// came from. It follows the de-facto precedence used by curl and most SDKs:
// ALL_PROXY < HTTP_PROXY < HTTPS_PROXY (more specific wins).
func (e EnvProxy) Effective(scheme string) (string, string) {
	switch scheme {
	case "https":
		if e.HTTPSProxy != "" {
			return e.HTTPSProxy, "HTTPS_PROXY"
		}
		if e.AllProxy != "" {
			return e.AllProxy, "ALL_PROXY"
		}
		if e.HTTPProxy != "" {
			return e.HTTPProxy, "HTTP_PROXY"
		}
	case "http":
		if e.HTTPProxy != "" {
			return e.HTTPProxy, "HTTP_PROXY"
		}
		if e.AllProxy != "" {
			return e.AllProxy, "ALL_PROXY"
		}
	default:
		if e.AllProxy != "" {
			return e.AllProxy, "ALL_PROXY"
		}
		if e.HTTPSProxy != "" {
			return e.HTTPSProxy, "HTTPS_PROXY"
		}
		if e.HTTPProxy != "" {
			return e.HTTPProxy, "HTTP_PROXY"
		}
	}
	return "", ""
}

// SystemProxy is the OS-level proxy configuration (macOS SystemConfiguration).
type SystemProxy struct {
	HTTPEnabled  bool   `json:"http_enabled"`
	HTTPAddr     string `json:"http_addr,omitempty"`
	HTTPSEnabled bool   `json:"https_enabled"`
	HTTPSAddr    string `json:"https_addr,omitempty"`
	SOCKSEnabled bool   `json:"socks_enabled"`
	SOCKSAddr    string `json:"socks_addr,omitempty"`
	PACEnabled   bool   `json:"pac_enabled"`
	PACURL       string `json:"pac_url,omitempty"`
	Raw          string `json:"raw,omitempty"`
}

// Any reports whether an OS-level proxy is active.
func (s SystemProxy) Any() bool {
	return s.HTTPEnabled || s.HTTPSEnabled || s.SOCKSEnabled || s.PACEnabled
}

// Resolver is one entry of the system DNS configuration.
type Resolver struct {
	Index       int      `json:"index"`
	Domain      string   `json:"domain,omitempty"`
	Nameservers []string `json:"nameservers,omitempty"`
	Options     []string `json:"options,omitempty"`
	Flags       string   `json:"flags,omitempty"`
	Reach       string   `json:"reach,omitempty"`
	Order       int      `json:"order,omitempty"`
	Timeout     int      `json:"timeout,omitempty"`
	IfIndex     int      `json:"if_index,omitempty"`
	IfName      string   `json:"if_name,omitempty"`
	Scoped      bool     `json:"scoped,omitempty"`
}

// DNSConfig is the parsed system DNS configuration.
type DNSConfig struct {
	Resolvers []Resolver `json:"resolvers"`
	Raw       string     `json:"-"`
}

// DefaultNameservers returns the nameservers of the default (no-domain)
// resolvers, in configuration order.
func (d *DNSConfig) DefaultNameservers() []string {
	if d == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range d.Resolvers {
		if r.Domain != "" && !r.Scoped {
			continue
		}
		for _, ns := range r.Nameservers {
			if !seen[ns] {
				seen[ns] = true
				out = append(out, ns)
			}
		}
	}
	if len(out) == 0 {
		for _, r := range d.Resolvers {
			for _, ns := range r.Nameservers {
				if !seen[ns] {
					seen[ns] = true
					out = append(out, ns)
				}
			}
		}
	}
	return out
}

// Route is a resolved route towards one address.
type Route struct {
	Queried     string   `json:"queried"`
	Destination string   `json:"destination,omitempty"`
	Mask        string   `json:"mask,omitempty"`
	Gateway     string   `json:"gateway,omitempty"`
	Interface   string   `json:"interface,omitempty"`
	Flags       []string `json:"flags,omitempty"`
	MTU         int      `json:"mtu,omitempty"`
	Source      string   `json:"source,omitempty"`
	Raw         string   `json:"-"`
	Err         string   `json:"error,omitempty"`
}

// Interface is a network interface description.
type Interface struct {
	Name   string   `json:"name"`
	Flags  []string `json:"flags,omitempty"`
	MTU    int      `json:"mtu,omitempty"`
	IPv4   []string `json:"ipv4,omitempty"`
	IPv6   []string `json:"ipv6,omitempty"`
	Status string   `json:"status,omitempty"`
	Media  string   `json:"media,omitempty"`
	Kind   string   `json:"kind,omitempty"`   // tun | tailscale | wireguard | physical | loopback | bridge | other
	Vendor string   `json:"vendor,omitempty"` // best-effort attribution hint
	Raw    string   `json:"-"`
}

// Agent is a running network-manipulating daemon we recognised.
type Agent struct {
	PID   int    `json:"pid"`
	User  string `json:"user,omitempty"`
	Kind  string `json:"kind"` // clash | mihomo | surge | sing-box | tailscale | wireguard | openvpn | anyconnect | shadowrocket | xray | v2ray | zerotier | warp | other
	Name  string `json:"name"` // human readable product name
	Comm  string `json:"comm,omitempty"`
	Path  string `json:"path,omitempty"`
	Args  string `json:"args,omitempty"`
	Match string `json:"match,omitempty"` // which pattern matched
}

// Socket is one open socket of a process.
type Socket struct {
	Command    string `json:"command,omitempty"`
	PID        int    `json:"pid"`
	User       string `json:"user,omitempty"`
	FD         string `json:"fd,omitempty"`
	Proto      string `json:"proto"` // TCP | UDP
	Family     string `json:"family,omitempty"`
	LocalAddr  string `json:"local_addr,omitempty"`
	LocalPort  int    `json:"local_port,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	State      string `json:"state,omitempty"`
	Raw        string `json:"-"`
}

// Listener is a listening socket we could attribute to a process.
type Listener struct {
	Command string `json:"command,omitempty"`
	PID     int    `json:"pid"`
	User    string `json:"user,omitempty"`
	Proto   string `json:"proto,omitempty"`
	Addr    string `json:"addr,omitempty"`
	Port    int    `json:"port"`
	Raw     string `json:"-"`
}

// DNSSource is one DNS answer set from one resolver path.
type DNSSource struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind"` // system | udp | doh
	Server     string   `json:"server,omitempty"`
	IPs        []string `json:"ips,omitempty"`
	DurationMs float64  `json:"duration_ms"`
	Err        string   `json:"error,omitempty"`
}

// DNSResult aggregates every DNS path we probed.
type DNSResult struct {
	Host          string      `json:"host"`
	Sources       []DNSSource `json:"sources,omitempty"`
	SystemIPs     []string    `json:"system_ips,omitempty"`
	ReferenceIPs  []string    `json:"reference_ips,omitempty"`
	ReferenceVia  string      `json:"reference_via,omitempty"`
	FakeIP        bool        `json:"fake_ip"`
	FakeIPReason  string      `json:"fake_ip_reason,omitempty"`
	Hijacked      bool        `json:"hijacked"`
	HijackReason  string      `json:"hijack_reason,omitempty"`
	Skipped       bool        `json:"skipped,omitempty"`
	SkippedReason string      `json:"skipped_reason,omitempty"`
}

// RTTScope values say what the kernel numbers of a TCP probe are measured
// against. A probe that went through the environment proxy only ever measured
// the hop to the proxy, so its RTT must never be read as the RTT to the target.
const (
	RTTScopeTarget = "target"
	RTTScopeProxy  = "proxy"
)

// TCPResult is the outcome of a TCP handshake probe.
type TCPResult struct {
	Mode       string  `json:"mode"` // direct | proxy
	ViaProxy   string  `json:"via_proxy,omitempty"`
	ProxyKind  string  `json:"proxy_kind,omitempty"`
	OK         bool    `json:"ok"`
	DurationMs float64 `json:"duration_ms"`
	LocalAddr  string  `json:"local_addr,omitempty"`
	RemoteAddr string  `json:"remote_addr,omitempty"`
	RemoteIP   string  `json:"remote_ip,omitempty"`
	LocalAgent bool    `json:"local_agent_answer"` // handshake answered by a local TUN/proxy
	Err        string  `json:"error,omitempty"`

	// RTTMs and Retransmits come from the kernel's TCP_INFO for the probe
	// socket, read while the connection is still open. They are pointers so
	// that "the platform cannot answer" is omitted instead of being reported
	// as a misleading 0; a measured 0 retransmissions is a real value and is
	// kept.
	RTTMs       *float64 `json:"rtt_ms,omitempty"`
	Retransmits *int     `json:"retransmits,omitempty"`
	// RTTScope is RTTScopeTarget or RTTScopeProxy. It is only set when the
	// kernel numbers above were actually read.
	RTTScope string `json:"rtt_scope,omitempty"`
}

// BannerResult is the outcome of a plain-text application banner read.
type BannerResult struct {
	Attempted     bool    `json:"attempted"`
	OK            bool    `json:"ok"`
	Bytes         int     `json:"bytes"`
	Preview       string  `json:"preview,omitempty"`
	DurationMs    float64 `json:"duration_ms"`
	Err           string  `json:"error,omitempty"`
	SkippedReason string  `json:"skipped_reason,omitempty"`
}

// TLSResult is the outcome of a TLS handshake probe.
type TLSResult struct {
	Attempted     bool    `json:"attempted"`
	OK            bool    `json:"ok"`
	DurationMs    float64 `json:"duration_ms"`
	ViaProxy      string  `json:"via_proxy,omitempty"`
	Version       string  `json:"version,omitempty"`
	CipherSuite   string  `json:"cipher_suite,omitempty"`
	ALPN          string  `json:"alpn,omitempty"`
	LeafSubject   string  `json:"leaf_subject,omitempty"`
	LeafIssuer    string  `json:"leaf_issuer,omitempty"`
	LeafNotAfter  string  `json:"leaf_not_after,omitempty"`
	ChainLen      int     `json:"chain_len,omitempty"`
	Verified      bool    `json:"verified"`
	VerifyErr     string  `json:"verify_error,omitempty"`
	SelfSigned    bool    `json:"self_signed"`
	MITMSuspect   bool    `json:"mitm_suspect"`
	MITMReason    string  `json:"mitm_reason,omitempty"`
	Err           string  `json:"error,omitempty"`
	SkippedReason string  `json:"skipped_reason,omitempty"`
}

// HTTPResult is the outcome of one HTTP request.
type HTTPResult struct {
	Label         string            `json:"label"` // h1-direct | h2-direct | h1-proxy ...
	Mode          string            `json:"mode"`  // direct | proxy
	ViaProxy      string            `json:"via_proxy,omitempty"`
	Proto         string            `json:"proto,omitempty"`
	OK            bool              `json:"ok"`
	Status        int               `json:"status,omitempty"`
	StatusText    string            `json:"status_text,omitempty"`
	DurationMs    float64           `json:"duration_ms"`
	Server        string            `json:"server,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Err           string            `json:"error,omitempty"`
	SkippedReason string            `json:"skipped_reason,omitempty"`
}

// WSResult is the outcome of a WebSocket upgrade probe.
type WSResult struct {
	Attempted  bool    `json:"attempted"`
	OK         bool    `json:"ok"`
	Path       string  `json:"path,omitempty"`
	Status     int     `json:"status,omitempty"`
	DurationMs float64 `json:"duration_ms"`
	AcceptOK   bool    `json:"accept_ok"`
	FrameRead  bool    `json:"frame_read"`
	Note       string  `json:"note,omitempty"`
	Err        string  `json:"error,omitempty"`
}

// SSEResult is the outcome of a server-sent-events liveness probe.
type SSEResult struct {
	Attempted    bool    `json:"attempted"`
	OK           bool    `json:"ok"`
	Path         string  `json:"path,omitempty"`
	Status       int     `json:"status,omitempty"`
	ContentType  string  `json:"content_type,omitempty"`
	DurationMs   float64 `json:"duration_ms"`
	FirstEventMs float64 `json:"first_event_ms,omitempty"`
	Events       int     `json:"events"`
	AliveAfterMs float64 `json:"alive_after_ms,omitempty"`
	StreamOpen   bool    `json:"stream_open"`
	Note         string  `json:"note,omitempty"`
	Err          string  `json:"error,omitempty"`
}

// ProbeResults bundles every application-layer probe.
type ProbeResults struct {
	TCP         []TCPResult  `json:"tcp,omitempty"`
	Banner      BannerResult `json:"banner,omitempty"`
	TLS         TLSResult    `json:"tls"`
	TLSViaProxy *TLSResult   `json:"tls_via_proxy,omitempty"`
	HTTP        []HTTPResult `json:"http,omitempty"`
	WS          WSResult     `json:"ws"`
	SSE         SSEResult    `json:"sse"`
}

// IPRule is one row of `ip rule list` (Linux policy routing). It exists so the
// diagnose layer can explain non-default policy routing (Tailscale table 52,
// Clash/mihomo fwmark → TUN table) without importing a platform package.
type IPRule struct {
	Priority int    `json:"priority"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	Table    string `json:"table,omitempty"`
	Action   string `json:"action,omitempty"`
	Raw      string `json:"raw,omitempty"`
}

// ProcessInfo is the result of --pid / --proc mode.
type ProcessInfo struct {
	Requested string   `json:"requested,omitempty"`
	PIDs      []int    `json:"pids,omitempty"`
	Command   string   `json:"command,omitempty"`
	Sockets   []Socket `json:"sockets,omitempty"`
	Note      string   `json:"note,omitempty"`
	Err       string   `json:"error,omitempty"`
}

// KernelTrace is what the optional eBPF helper saw (--ebpf, Linux only).
type KernelTrace struct {
	Status     string `json:"status"` // ok | partial | unavailable
	ReasonCode string `json:"reason_code"`
	Err        string `json:"error"`
	// Features lists what was observed: tcp_state, retransmit, reset,
	// drop_reason, device_path.
	Features []string `json:"features,omitempty"`
	// LostEvents above 0 means "not seen" proves nothing.
	LostEvents int64 `json:"lost_events"`
	// UnparsedPackets counts TCP packets the programs could not read; above 0
	// it means the same as lost events.
	UnparsedPackets int64        `json:"unparsed_packets"`
	WindowMs        float64      `json:"window_ms"`
	Flows           []KernelFlow `json:"flows,omitempty"`
}

// KernelFlow is one TCP connection as the kernel saw it.
type KernelFlow struct {
	ID    int    `json:"id"`             // serial number inside this report
	Scope string `json:"scope"`          // probe | watch
	Mode  string `json:"mode,omitempty"` // direct | proxy, probes only
	PID   int    `json:"pid,omitempty"`
	// Command is the kernel's short task name, never a command line.
	Command string `json:"command,omitempty"`
	// RequestedAddr is what the probe dialled, RemoteAddr what the socket was
	// connected to and WireAddr the destination of the SYN when that differs.
	RequestedAddr string  `json:"requested_addr,omitempty"`
	LocalAddr     string  `json:"local_addr,omitempty"`
	RemoteAddr    string  `json:"remote_addr,omitempty"`
	WireAddr      string  `json:"wire_addr,omitempty"`
	Outcome       string  `json:"outcome"`
	DurationMs    float64 `json:"duration_ms"`
	SynSent       int     `json:"syn_sent"`
	Retransmits   int     `json:"retransmits"`
	EgressIface   string  `json:"egress_iface"`
	ReplyIface    string  `json:"reply_iface"`
	// ReplySeen says that an answer arrived on a network device. ReplyIfIndex
	// is that device; both stay when its name can no longer be resolved.
	ReplySeen    bool `json:"reply_seen"`
	ReplyIfIndex int  `json:"reply_ifindex,omitempty"`
	// Ambiguous says that two connections claim the addresses of this one, so
	// an answer could not be told apart: no fact of a packet is kept for it,
	// and "not seen" proves nothing either.
	Ambiguous bool   `json:"ambiguous"`
	Reset     string `json:"reset"` // received | sent
	SameNetNS bool   `json:"same_netns"`

	Drops []KernelDrop `json:"drops,omitempty"`
}

// KernelDrop counts the packets of a connection this machine dropped.
type KernelDrop struct {
	Reason    string `json:"reason"` // the kernel's own name
	Iface     string `json:"iface"`  // empty when the packet had no device yet
	Direction string `json:"direction"`
	Count     int    `json:"count"`
}

// Report is the whole diagnosis.
type Report struct {
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	Platform    string    `json:"platform"`
	Mode        string    `json:"mode"` // target | pid | proc
	// Lang is the language every natural-language field of this report was
	// rendered in: "en" or "zh". Machine enums (severity, code, layer, mode,
	// confidence, kind, …) stay English regardless.
	Lang       string       `json:"lang"`
	Target     Target       `json:"target"`
	Env        EnvProxy     `json:"env_proxy"`
	SysProxy   *SystemProxy `json:"system_proxy,omitempty"`
	DNSConfig  *DNSConfig   `json:"dns_config,omitempty"`
	Agents     []Agent      `json:"agents,omitempty"`
	Routes     []Route      `json:"routes,omitempty"`
	Interfaces []Interface  `json:"interfaces,omitempty"`
	Listeners  []Listener   `json:"listeners,omitempty"`
	DNS        DNSResult    `json:"dns"`
	Probes     ProbeResults `json:"probes"`
	IPRules    []IPRule     `json:"ip_rules,omitempty"`
	Process    *ProcessInfo `json:"process,omitempty"`
	// KernelTrace is only present when --ebpf was given.
	KernelTrace *KernelTrace `json:"kernel_trace,omitempty"`
	Findings    []Finding    `json:"findings,omitempty"`
	Verdict     string       `json:"verdict,omitempty"`
	DurationMs  float64      `json:"duration_ms"`
}
