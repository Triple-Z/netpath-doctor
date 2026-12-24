package i18n

// enCatalog is the English message catalogue. It is also the fallback for any
// language whose catalogue is missing a key, and the source of truth for
// "what does an unambiguous, mojibake-free report look like".
//
// Every key here has a twin in catalog_zh.go with exactly the same named
// placeholders — TestCatalogParity and TestPlaceholderParity enforce it.
var enCatalog = map[MsgID]string{
	// ------------------------------------------------------------ lang errors
	MsgErrLangUnknown: "unknown language {value} from {source} (supported: en, zh)",
	MsgErrLangMissing: "--lang needs a value (supported: en, zh)",

	// ------------------------------------------------------------------- usage
	MsgUsageTitle:      "netpath-doctor — network path diagnosis for AI tool chains running alongside several proxies",
	MsgUsageUsage:      "Usage:",
	MsgUsageLineTarget: "  netpath-doctor [flags] <domain | host:port | url>",
	MsgUsageLinePID:    "  netpath-doctor --pid <pid>",
	MsgUsageLineProc:   "  netpath-doctor --proc <name>",
	MsgUsageExamples:   "Examples:",
	MsgUsageExample1:   "  netpath-doctor api.anthropic.com",
	MsgUsageExample2:   "  netpath-doctor github.com:22",
	MsgUsageExample3:   "  netpath-doctor --ws --sse https://api.openai.com/v1",
	MsgUsageExample4:   "  netpath-doctor --json api.anthropic.com",
	MsgUsageExample5:   "  netpath-doctor --proc opencode",
	MsgUsageFlags:      "Flags:",

	// ------------------------------------------------------------------- flags
	MsgFlagPID:         "inspect the sockets of a running process instead of a target",
	MsgFlagProc:        "inspect every process whose command line contains this name",
	MsgFlagPort:        "target port (default 443, or taken from host:port / URL)",
	MsgFlagPath:        "HTTP path used for the HTTP / WS / SSE probes",
	MsgFlagJSON:        "emit machine-readable JSON",
	MsgFlagNoColor:     "disable ANSI colour",
	MsgFlagTimeout:     "per-layer timeout",
	MsgFlagWS:          "probe a WebSocket upgrade",
	MsgFlagWSPath:      "path used by the WebSocket probe",
	MsgFlagSSE:         "probe a server-sent-events stream",
	MsgFlagSSEPath:     "path used by the SSE probe",
	MsgFlagSSEHold:     "how long to hold an SSE stream open",
	MsgFlagNoDoH:       "skip the authenticated DoH reference lookup",
	MsgFlagDoH:         "custom DoH endpoint, e.g. https://1.1.1.1/dns-query (repeatable via comma)",
	MsgFlagNoUDP:       "skip raw UDP queries to the configured nameservers",
	MsgFlagNoHTTP:      "skip the HTTP/1.1 and HTTP/2 probes",
	MsgFlagNoTLS:       "force plain-text probing even on a TLS port",
	MsgFlagTLS:         "force a TLS probe even on a non-standard port",
	MsgFlagInsecure:    "skip TLS certificate verification for the probes",
	MsgFlagVerbose:     "verbose output",
	MsgFlagVersion:     "print the version and exit",
	MsgFlagFakeIPRange: "extra CIDR to treat as fake-IP (comma separated)",
	MsgFlagMaxIPs:      "how many resolved addresses to trace",
	MsgFlagRedact:      "share-safe output: scrub LAN/public IPs, usernames, home directories, MAC addresses, launch arguments and private host names",
	MsgFlagShare:       "alias for --redact",
	MsgFlagLang:        "output language: en or zh (default: auto-detect, falls back to en)",

	// ----------------------------------------------------------- cli messages
	MsgErrNeedTarget:       "a target is required (domain / host:port / URL), or use --pid / --proc",
	MsgErrParseURL:         "cannot parse URL {url}: {err}",
	MsgErrEmptyTarget:      "empty target",
	MsgErrDoHParse:         "cannot parse DoH endpoint {url}: {err}",
	MsgErrDoHScheme:        "a DoH endpoint must be https://, got {url}",
	MsgErrDoHResolve:       "cannot resolve DoH endpoint host {host}: {err}",
	MsgErrProcNotFound:     "no process whose command line contains {name} was found",
	MsgSkipDirectTCPFailed: "direct TCP already failed ({err}); skipping the probes that would also go direct",
	MsgSkipPlaintextPort:   "port {port} is treated as plaintext (--tls forces a TLS probe)",
	MsgSkipProcModeNoDNS:   "process mode does not resolve DNS",

	// ------------------------------------------------------- diagnose helpers
	MsgAttrOwnerUnknown:  "Unknown",
	MsgAttrOwnerLoopback: "Kernel Loopback",
	MsgAttrOwnerPhysical: "Physical NIC",
	MsgAttrOwnerNoDaemon: "Unknown (no matching daemon found)",
	MsgAttrBasisNoIface:  "no interface information",
	MsgAttrBasisNoInfer:  "ownership cannot be inferred from the address / name",
	MsgAttrBasisIface:    "interface {name} kind={kind}",
	MsgAttrBasisFakeIP:   "address/gateway falls inside a fake-ip range",
	MsgAttrBasisFDInfo:   "{source} reports iff: {name}, held by pid {pid} ({comm})",
	MsgAttrBasisSvcTails: "system network services include Tailscale",
	MsgAttrBasisSvcOther: "system network services include {service}",
	MsgAttrBasisSep:      "; ",
	MsgListSep:           "; ",
	MsgEgressDefault:     "egress interface",
	MsgVerdictCrit:       "the path has {n} blocking problem(s): {codes}",
	MsgVerdictWarn:       "the path works but has {n} risk(s): {codes}",
	MsgVerdictOK:         "the path is healthy: no hijack, conflict or block detected",

	MsgDNSFakeIPBase:     "{host} resolves to {ips} ({reason})",
	MsgDNSFakeIPHealthy:  "; but the application layer came up, so the proxy really did forward this connection to the real server",
	MsgDNSFakeIPUnprobed: "; no application-layer probe was run, so end-to-end reachability is not yet verified at L7",
	MsgDNSFakeIPActDef:   "confirm this is an intentional fake-ip TUN mode; if not, turn off TUN / fake-ip in the proxy client",
	MsgDNSFakeIPActCrit:  "fake-ip disagrees with the real answer and the application layer did not respond: suspect an unreachable target first, or a non-HTTP port (SSH / database) swallowed by the TUN",
	MsgDNSFakeIPActUnpr:  "confirm this is an intentional fake-ip TUN mode; to verify end-to-end reachability, enable the matching application-layer probe or compare the same domain on port 443",
	MsgDNSHijackHealthy:  "; the application layer still came up, so the hijack has not caused an actual outage yet",
	MsgDNSHijackUnprobed: "; no application-layer probe was run, so it is not yet known whether this fake-IP hijack blocks anything",

	// ------------------------------------------------------------------ render
	MsgRenderTarget:   "Target  ",
	MsgRenderMode:     "Mode  ",
	MsgRenderFindings: "Findings",
	MsgRenderVerdict:  "Summary  ",
	MsgRenderDuration: "took {ms}ms",
	MsgRenderNone:     "(none)",

	MsgSectionProcess:  "Process",
	MsgSectionEnv:      "Env Proxy",
	MsgSectionSysProxy: "System Proxy",
	MsgSectionAgents:   "Intercepting Agents",
	MsgSectionDNS:      "DNS Resolution Chain",
	MsgSectionRoute:    "Route Match",
	MsgSectionIface:    "Egress Interface",
	MsgSectionTCP:      "TCP Handshake",
	MsgSectionBanner:   "Application Banner",
	MsgSectionTLS:      "TLS Handshake",
	MsgSectionHTTP:     "HTTP/1.1 & HTTP/2",
	MsgSectionWS:       "WebSocket Upgrade",
	MsgSectionSSE:      "SSE Stream Liveness",

	MsgProcNotBound:     "target mode is not bound to a process (use --pid / --proc to pin one)",
	MsgProcReadFailed:   "read failed: {err}",
	MsgProcNoSockets:    "no open network socket right now",
	MsgProcNoteFakeIP:   "⚠ fake-IP (intercepted by the TUN)",
	MsgProcNoteCGNAT:    "Tailscale / overlay",
	MsgProcNoteLoopback: "local loopback",

	MsgAgentsNone:     "no known proxy / VPN daemon found",
	MsgEnvNone:        "HTTP_PROXY / HTTPS_PROXY / ALL_PROXY are unset → the process connects directly",
	MsgEnvNoteFakeIP:  "✗ the proxy address itself is a fake-IP",
	MsgSysProxyNoPlat: "this platform has no single system-wide proxy configuration",
	MsgSysProxyAllOff: "every system proxy is off (HTTP/HTTPS/SOCKS/PAC)",

	MsgDNSUpstream:    "upstream nameserver: {ns}",
	MsgDNSNoRecord:    "(no record)",
	MsgDNSFakeIPLabel: "FAKE-IP: ",
	MsgDNSHijackLabel: "HIJACK: ",
	MsgDNSReference:   "reference ({via}): {ips}",

	MsgRouteNoAddr:      "no address to query",
	MsgRouteQueryFailed: "query for {addr} failed: {err}",
	MsgRouteOnLink:      "gateway (on-link, direct)",
	MsgRouteFakeIPGW:    "fake-IP gateway",

	MsgIfaceNone:       "no interface information",
	MsgIfaceNoteFakeIP: "fake-IP TUN",
	MsgIfaceNoteTails:  "Tailscale / overlay",
	MsgIfaceNoteTUN:    "TUN",
	MsgIfaceNotePhys:   "physical NIC",
	MsgIfaceOwner:      "owner: {owner}",
	MsgIfaceBasis:      "basis: {basis}",

	MsgTCPNotRun:      "not run",
	MsgTCPLabelDirect: "direct",
	MsgTCPLabelProxy:  "via proxy({kind})",
	MsgTCPFail:        "{label} failed",
	MsgTCPOK:          "{label}  OK",
	MsgTCPLocalAgent:  "the peer is a fake-IP: the handshake was answered by the local TUN/proxy, the real remote is still unverified",
	MsgTCPRTTTarget:   "kernel TCP_INFO: rtt {rtt}ms, retransmits {retrans} (this socket to the address dialled)",
	MsgTCPRTTProxy:    "kernel TCP_INFO: rtt {rtt}ms, retransmits {retrans} (this socket to the proxy hop, not to the target)",

	MsgBannerNotApply: "port not applicable (the server does not speak first, or TLS is already in use)",
	MsgBannerReceived: "received {bytes} bytes",
	MsgBannerNone:     "no application-layer data received",

	MsgTLSNotRun:  "not run",
	MsgTLSSkipped: "skipped: {reason}",
	MsgTLSFail:    "handshake failed",

	MsgHTTPNotRun: "not run",
	MsgHTTPFail:   "{label} failed",

	MsgWSDisabled:  "not enabled (turn on with --ws)",
	MsgWSFail:      "upgrade failed",
	MsgWSNoUpgrade: "HTTP {status}, not upgraded",

	MsgSSEDisabled: "not enabled (turn on with --sse)",
	MsgSSEFail:     "probe failed",
	MsgSSEReceived: "received {events} events, first event at {first}ms",
	MsgSSEAlive:    "stream still open at {ms}ms",

	// ------------------------------------------------------------------- probe
	MsgProbeDNSIPLiteral:      "target is an IP literal, no DNS involved",
	MsgProbeDNSHijackRef:      "the system resolver returned fake-IP {ip} ({reason}) while {via} returned the real address {ips}",
	MsgProbeDNSHijackFakeIP:   "the system resolver returned fake-IP {ip} ({reason})",
	MsgProbeDNSHijackMismatch: "the system answer differs from {via} (possibly CDN geo-scheduling variance)",

	MsgProbeTLSMITMIssuer:    "the certificate Issuer/Subject contains {hint}, which suggests MITM interception",
	MsgProbeTLSMITMSelfSign:  "the server certificate is self-signed (Subject == Issuer)",
	MsgProbeTLSMITMUnknownCA: "the certificate chain does not link to a system trust root (UnknownAuthority), which suggests a corporate firewall / capture tool replaced the certificate",

	MsgProbeWSNoUpgrade:      "server did not upgrade (HTTP {status})",
	MsgProbeWSAcceptMismatch: "Sec-WebSocket-Accept mismatch",
	MsgProbeWSFrame:          "received {frame}",
	MsgProbeWSNoFrame:        "upgraded, no server frame within 1.5s",

	MsgProbeSSEHTTP4xx:      "HTTP {status}: the path is open, but this endpoint does not offer SSE (usually missing auth or a wrong path)",
	MsgProbeSSENotStream:    "the response is not text/event-stream",
	MsgProbeSSEClosed:       "the stream was closed by the server",
	MsgProbeSSEReadFail:     "reading the event stream failed: {err}",
	MsgProbeSSEEventsClosed: "received {events} events, but the stream was closed by the server within {hold}",
	MsgProbeSSEEventsOpen:   "received {events} events, stream stayed open for {hold}",
	MsgProbeSSENoEventsOpen: "no event received, but the stream stayed open for {hold} (keep-alive works)",
	MsgProbeSSENoEvents:     "no event received within {hold}",

	MsgProbeProxyAuth: "proxy CONNECT returned {status} (the proxy requires authentication; put user:password in the proxy URL)",

	// ---------------------------------------------------------------- findings
	// env
	"finding.ENV_PROXY_SET.title":  "a proxy is configured in the environment variables",
	"finding.ENV_PROXY_SET.detail": `HTTP_PROXY="{http}" HTTPS_PROXY="{https}" ALL_PROXY="{all}" NO_PROXY="{noproxy}" (set by: {keys})`,
	"finding.ENV_PROXY_SET.action": "make sure this proxy port really is the entry point of the current TUN / system proxy, otherwise you end up with a double proxy",

	"finding.ENV_PROXY_NONE.title":  "no proxy in the environment variables",
	"finding.ENV_PROXY_NONE.detail": "HTTP_PROXY / HTTPS_PROXY / ALL_PROXY are all unset, so the process connects to the target directly",

	"finding.ENV_PROXY_ROOT_LISTENER.title":  "the env proxy port is reachable (its listener is invisible to an unprivileged user)",
	"finding.ENV_PROXY_ROOT_LISTENER.detail": "{raw} points at {host}:{port}: an unprivileged lsof cannot see the listener, but a TCP liveness probe succeeded. The listener is very likely running as root/system (the usual shape of Surge / Clash Verge Service Mode)",
	"finding.ENV_PROXY_ROOT_LISTENER.action": "no action needed; re-run with sudo to see the listener process, or inspect the proxy process directly with --pid/--proc",

	"finding.ENV_PROXY_DEAD.title":  "the env proxy port is unusable",
	"finding.ENV_PROXY_DEAD.detail": "{raw} points at {host}:{port}, where there is neither a visible listener nor a successful TCP liveness probe (the proxy process may have exited, or a Fake-IP TUN is swallowing it)",
	"finding.ENV_PROXY_DEAD.action": "restart the proxy client, or remove that proxy from the environment variables",

	"finding.ENV_PROXY_FAKEIP.title":  "the env proxy address itself is a fake-IP",
	"finding.ENV_PROXY_FAKEIP.detail": "the host part of {raw} is {host}, which is inside a fake-IP range, so even connecting to the proxy is intercepted by the TUN first",
	"finding.ENV_PROXY_FAKEIP.action": "change the proxy address to 127.0.0.1:<port> or a real IP",

	"finding.ENV_PROXY_NO_LOCALHOST_BYPASS.title":  "NO_PROXY does not cover localhost",
	"finding.ENV_PROXY_NO_LOCALHOST_BYPASS.detail": `NO_PROXY="{noproxy}" does not contain localhost/127.0.0.1, so local services (MCP servers, local models, IDE daemons) are pushed through the proxy`,
	"finding.ENV_PROXY_NO_LOCALHOST_BYPASS.action": "add 127.0.0.1,localhost,::1 to NO_PROXY",

	"finding.ENV_AND_SYSTEM_PROXY.title":  "the system proxy and the env proxy are both active",
	"finding.ENV_AND_SYSTEM_PROXY.detail": "system proxy HTTP={http} HTTPS={https} SOCKS={socks}; environment variables {keys}. The two chains may exit through different nodes, producing a double hop or a loop",
	"finding.ENV_AND_SYSTEM_PROXY.action": "keep only one proxy chain",

	// agents
	"finding.AGENTS_RUNNING.title":  "network-intercepting processes running on this host",
	"finding.AGENTS_RUNNING.detail": "{agents}",

	"finding.MULTI_AGENT.title":  "several network proxies / VPNs are online at once",
	"finding.MULTI_AGENT.detail": "detected {n} kinds of intercepting processes ({kinds}). When several TUNs hold the default route at the same time, the one installed last silently steals the traffic, and non-HTTP ports are swallowed first",
	"finding.MULTI_AGENT.action": "keep only one proxy while troubleshooting and verify them one by one",

	"finding.EGRESS_OWNER.title":  "egress interface ownership",
	"finding.EGRESS_OWNER.detail": "{iface} is owned by {owner} (pid {pid}, confidence {confidence}; basis: {basis})",

	// dns
	"finding.DNS_SKIPPED.title": "the target is already an IP, no resolution needed",

	"finding.DNS_FAKEIP.title":  "DNS returned a fake-IP",
	"finding.DNS_FAKEIP.detail": "{host} resolves to {ips} ({reason})",
	"finding.DNS_FAKEIP.action": "confirm this is an intentional fake-ip TUN mode; if not, turn off TUN / fake-ip in the proxy client",

	"finding.DNS_HIJACKED.title":  "DNS resolution is hijacked",
	"finding.DNS_HIJACKED.action": "compare against the DoH reference answer; if only the system resolver returns a fake-IP, the hijack happens in the local proxy rather than on the network",

	"finding.DNS_NO_REFERENCE.title":  "no DoH reference answer could be obtained",
	"finding.DNS_NO_REFERENCE.detail": "every DoH endpoint failed, so we cannot tell whether the answer was poisoned (this host may block 1.1.1.1/8.8.8.8:443, or the network needs a proxy to reach the internet)",
	"finding.DNS_NO_REFERENCE.action": "add --no-doh to turn it off, or pass a reachable DoH endpoint with --doh",

	"finding.DNS_UDP_INTERCEPTED.title":  "raw UDP 53 to public DNS is rewritten too",
	"finding.DNS_UDP_INTERCEPTED.detail": "queried {n} upstream nameservers directly over UDP 53 and every one returned a fake-IP, so the hijack happens at the network layer (transparent TUN interception) rather than in the resolver configuration",
	"finding.DNS_UDP_INTERCEPTED.action": "this is normal for a transparent proxy, but it means any tool that bypasses the TUN gets a wrong address",

	"finding.DNS_DUALSTACK_SPLIT.title":  "DNS returns a fake-IPv4 next to a real public IPv6",
	"finding.DNS_DUALSTACK_SPLIT.detail": "the A record of {host} is fake-IP {fake} while the AAAA record is the real public address {real}. An IPv6-preferring client bypasses the proxy TUN and connects directly, which typically shows up as timeouts, blocking, or an unexpected egress IP",
	"finding.DNS_DUALSTACK_SPLIT.action": "enable IPv6 interception / an IPv6 fake-ip range in the proxy client, or pin a rule for this domain; otherwise disable IPv6 preference for the client",

	// route
	"finding.ROUTE_QUERY_FAILED.title": "route lookup failed",

	"finding.ROUTE_CATCHALL_TUN.title":  "a catch-all route is taking over all traffic",
	"finding.ROUTE_CATCHALL_TUN.detail": "the routing table has {n} aggregated routes (shortest /{prefix}) pointing the public address space at tunnel device {ifaces} — that is how a proxy client steals the default route. Target {queried} currently matches {hit}, egress interface {iface}",
	"finding.ROUTE_CATCHALL_TUN.action": "if you only want the browser to use the proxy, switch the proxy client to rule mode instead of TUN global interception",

	"finding.ROUTE_GATEWAY_FAKEIP.title":  "the next-hop gateway is a fake-IP address",
	"finding.ROUTE_GATEWAY_FAKEIP.detail": "the gateway of `route get {queried}` is {gateway} (fake-IP range), which is the typical shape of a TUN device",

	"finding.POLICY_ROUTING.title":  "non-default policy routing detected (ip rule)",
	"finding.POLICY_ROUTING.detail": "{n} non-default ip rules: {rules}. Tailscale (table 52) and Clash/mihomo (fwmark → TUN table) both use policy routing to steer traffic into their own tables",
	"finding.POLICY_ROUTING.action": "first confirm which client owns each table; when two policy routes stack, the later one silently steals the traffic",

	"finding.PORT_NONHTTP_ON_TUN.title":  "a non-HTTP port is going through a fake-IP TUN",
	"finding.PORT_NONHTTP_ON_TUN.detail": "target port {port} is not a common HTTP/HTTPS port, yet traffic for {host} is already intercepted by {iface} ({ips} is a fake-IP). Almost every proxy client only fully forwards and rule-matches 80/443; other ports may be answered locally and then silently dropped",
	"finding.PORT_NONHTTP_ON_TUN.action": "compare with `--port 443` on the same domain over HTTPS: if 443 works and this port hangs, the TUN is swallowing it; add a DIRECT rule for the port to bypass",

	// tcp
	"finding.TCP_DIRECT_BLOCKED_PROXY_OK.title":  "direct TCP is blocked (expected: egress goes through the env proxy)",
	"finding.TCP_DIRECT_BLOCKED_PROXY_OK.detail": "the direct connection to {host}:{port} failed: {err}; but the chain through the env proxy (TCP tunnel + TLS/HTTP) already works, which is the normal shape of a proxy-only egress environment",
	"finding.TCP_DIRECT_BLOCKED_PROXY_OK.action": "no action needed; if you really need a direct path, check the proxy client's DIRECT rules and the local firewall",

	"finding.TCP_FAIL.title":  "TCP handshake failed ({mode})",
	"finding.TCP_FAIL.detail": "connecting to {host}:{port} failed: {err}",
	"finding.TCP_FAIL.action": "check the target port, the proxy rules and the firewall policy",

	"finding.TCP_ANSWERED_LOCALLY.title":  "the TCP handshake was answered by the local TUN/proxy",
	"finding.TCP_ANSWERED_LOCALLY.detail": "target address {ip} is a fake-IP, so the SYN of the {mode} handshake was answered directly by the local utun/proxy ({ms}ms); whether the real remote is reachable is still unverified",
	"finding.TCP_ANSWERED_LOCALLY.action": "a successful TCP handshake does not mean the path works; you must look at the application layer (banner / TLS / HTTP)",

	"finding.TCP_VIA_ENV_PROXY.title":  "connected successfully through the env proxy",
	"finding.TCP_VIA_ENV_PROXY.detail": "tunnelled to {host}:{port} through {proxy} ({kind}) in {ms}ms",

	// banner / l7
	"finding.L7_BANNER_SKIPPED.title": "the application-layer banner read was skipped",

	"finding.L7_BANNER_OK.title":  "the application layer responded",
	"finding.L7_BANNER_OK.detail": "port {port} returned {bytes} bytes: {preview}",

	"finding.L7_SWALLOWED.title":  "TCP connected but the application layer stayed silent (the connection was swallowed)",
	"finding.L7_SWALLOWED.detail": "port {port} completed the handshake but produced no application-layer data within {ms}ms: {err}. This is the classic symptom of a Fake-IP TUN / local proxy intercepting a non-HTTP port — the proxy only answered the TCP handshake and never really forwarded the traffic",
	"finding.L7_SWALLOWED.action": "add this port / domain to a DIRECT rule in the proxy client, or switch to a mode that does not take over the TUN; you can also compare with --port 443 on the same domain over HTTPS",

	"finding.L7_BANNER_FAIL.title":  "the application-layer read failed",
	"finding.L7_BANNER_FAIL.detail": "port {port}: {err}",

	// tls
	"finding.TLS_VIA_PROXY_FAIL.title":  "the TLS handshake through the env proxy failed",
	"finding.TLS_VIA_PROXY_FAIL.action": "the proxy tunnel is up but the handshake failed: check whether the proxy applies a MITM / interception rule to this domain, or whether the target itself is unreachable",

	"finding.TLS_SKIPPED.title": "the TLS probe was skipped",

	"finding.TLS_DIRECT_BLOCKED_PROXY_OK.title":  "the direct TLS handshake failed (expected: egress goes through the env proxy)",
	"finding.TLS_DIRECT_BLOCKED_PROXY_OK.detail": "the direct handshake failed: {err}; the chain through the env proxy already works — see the TLS_VIA_PROXY_* findings for the certificate / MITM state",

	"finding.TLS_FAIL.title":  "the TLS handshake failed",
	"finding.TLS_FAIL.action": "if TCP works but TLS fails, a middlebox is most likely resetting the connection or the SNI is blocked",

	"finding.TLS_MITM.title":  "TLS is suspected of being MITM-intercepted",
	"finding.TLS_MITM.detail": "{reason}; certificate Subject={subject} Issuer={issuer}",
	"finding.TLS_MITM.action": "check whether a packet-capturing / corporate firewall certificate is installed; your AI API keys pass through this middlebox",

	"finding.TLS_OK.title":  "the TLS handshake is healthy",
	"finding.TLS_OK.detail": "{version} {cipher} ALPN={alpn} Issuer={issuer}",

	"finding.TLS_UNVERIFIED.title":  "the TLS handshake succeeded but the certificate chain cannot be verified",
	"finding.TLS_UNVERIFIED.detail": "Subject={subject} Issuer={issuer}; {err}",

	"finding.TLS_VIA_PROXY_MITM.title":  "TLS through the env proxy is suspected of being MITM-intercepted",
	"finding.TLS_VIA_PROXY_MITM.detail": "{reason}; certificate Subject={subject} Issuer={issuer}",
	"finding.TLS_VIA_PROXY_MITM.action": "check whether a packet-capturing / corporate firewall certificate is installed; your AI API keys pass through this middlebox",

	"finding.TLS_VIA_PROXY_OK.title":  "the TLS handshake through the env proxy is healthy",
	"finding.TLS_VIA_PROXY_OK.detail": "{version} {cipher} ALPN={alpn} Issuer={issuer}",

	"finding.TLS_VIA_PROXY_UNVERIFIED.title":  "TLS through the env proxy succeeded but the certificate chain cannot be verified",
	"finding.TLS_VIA_PROXY_UNVERIFIED.detail": "Subject={subject} Issuer={issuer}; {err}",

	// http
	"finding.HTTP_SKIPPED.title": "the HTTP probe was skipped ({label})",

	"finding.HTTP_DIRECT_BLOCKED_PROXY_OK.title":  "direct HTTP failed ({label}, expected: egress goes through the env proxy)",
	"finding.HTTP_DIRECT_BLOCKED_PROXY_OK.detail": "{err}; the request through the env proxy already succeeded, so the direct failure is the normal shape of a proxy-only egress environment",

	"finding.HTTP_FAIL.title": "the HTTP request failed ({label})",

	"finding.HTTP_AUTH_REQUIRED.title":  "HTTP is reachable ({label}, authentication required)",
	"finding.HTTP_AUTH_REQUIRED.detail": "{label} {status} {statustext}, proto={proto} server={server} — the path is open at the application layer; what is missing is the API key, not the network",

	"finding.HTTP_5XX.title":  "the server returned 5xx ({label})",
	"finding.HTTP_5XX.detail": "{label} {status} {statustext} server={server}",

	"finding.HTTP_4XX.title":  "HTTP {status} ({label})",
	"finding.HTTP_4XX.detail": "{label} {status} {statustext} proto={proto}",

	"finding.HTTP_OK.title":  "HTTP is healthy ({label})",
	"finding.HTTP_OK.detail": "{label} {status} {statustext} proto={proto} server={server}",

	// streams
	"finding.WS_OK.title":  "the WebSocket upgrade succeeded",
	"finding.WS_OK.detail": "path={path} 101 Switching Protocols, Sec-WebSocket-Accept verified; {note}",

	"finding.WS_NOT_OFFERED.title":  "this path does not offer WebSocket",
	"finding.WS_NOT_OFFERED.detail": "path={path} returned HTTP {status} ({note}). The path itself is open; use --ws-path to point at a real endpoint if you want to verify WS",

	"finding.WS_FAIL.title":  "the WebSocket upgrade failed",
	"finding.WS_FAIL.detail": "path={path} status={status} {note} {err}",
	"finding.WS_FAIL.action": "check this layer first when an IDE Agent / MCP long connection keeps dropping",

	"finding.SSE_OK.title":  "the SSE stream is available",
	"finding.SSE_OK.detail": "path={path} received {events} events, first event at {first}ms, stream still open at {alive}ms",

	"finding.SSE_NOT_OFFERED.title":  "this path does not offer SSE",
	"finding.SSE_NOT_OFFERED.detail": "path={path} returned HTTP {status} ({note}). The path itself is open; use --sse-path to point at a real endpoint if you want to verify streaming",

	"finding.SSE_FAIL.title":  "the SSE stream probe failed",
	"finding.SSE_FAIL.detail": "path={path} status={status} content-type={contenttype} {note} {err}",
	"finding.SSE_FAIL.action": "when a streaming response is truncated or the first byte is delayed, check whether the proxy is buffering the response body",

	// process
	"finding.PROC_INSPECT_FAILED.title":  "could not read the process sockets",
	"finding.PROC_INSPECT_FAILED.action": "the target process was started by root; re-running with sudo gives a complete view",

	"finding.PROC_NO_SOCKETS.title":  "the process currently has no network connection",
	"finding.PROC_NO_SOCKETS.detail": "pid {pids} has no open TCP/UDP socket",

	"finding.PROC_TRAFFIC_FAKEIP.title":     "this process has outbound connections on fake-IP",
	"finding.PROC_TRAFFIC_FAKEIP.title.all": "every outbound connection of this process is on fake-IP",
	"finding.PROC_TRAFFIC_FAKEIP.detail":    "{fake}/{total} connections have a fake-IP peer, so the traffic is intercepted by the TUN; as soon as a proxy rule does not cover that port the connection hangs silently",
	"finding.PROC_TRAFFIC_FAKEIP.action":    "configure a DIRECT or dedicated rule for this process / port in the proxy client",

	"finding.PROC_TRAFFIC_TAILSCALE.title":  "this process has Tailscale / overlay connections",
	"finding.PROC_TRAFFIC_TAILSCALE.detail": "{n} connections have a peer inside 100.64.0.0/10",

	"finding.PROC_SPLIT_PATH.title":  "the same process uses both real IPs and fake-IPs",
	"finding.PROC_SPLIT_PATH.detail": "{pub} real public connections, {fake} fake-IP connections. When the split rules are inconsistent, debugging shows the bizarre \"half the requests work, half time out\" pattern",

	// ------------------------------------------------------------ kernel trace
	MsgFlagEBPF:       "also observe the TCP probes in the kernel (Linux; needs the separately installed netpath-doctor-ebpf helper). Temporarily loads observation-only eBPF programs",
	MsgFlagEBPFHelper: "path of the netpath-doctor-ebpf helper (default: next to this executable)",
	MsgFlagWatch:      "with --ebpf and --pid / --proc: follow new TCP connections for this long, e.g. 10s (at most 60s)",

	MsgErrWatchUsage:      "--watch needs both --ebpf and --pid or --proc",
	MsgErrWatchRange:      "--watch must be longer than 0 and at most {max}",
	MsgErrEBPFNeedsWatch:  "--ebpf with --pid / --proc needs an observation window, e.g. --watch 10s",
	MsgErrHelperNeedsEBPF: "--ebpf-helper has no effect without --ebpf",

	MsgSectionKtrace:      "Kernel Trace (eBPF)",
	MsgKtraceOff:          "not available: {reason}",
	MsgKtracePartial:      "incomplete: {reason}",
	MsgKtraceLost:         "{n} events were lost: conclusions of the kind \"not seen\" are switched off",
	MsgKtraceUnparsed:     "{n} TCP packets could not be read: conclusions of the kind \"not seen\" are switched off",
	MsgKtraceWatch:        "{n} new TCP connections within {ms}ms",
	MsgKtraceNoFlows:      "no TCP connection was opened while the kernel was observed",
	MsgKtraceNoFlowsMaybe: "no TCP connection was recorded, but the observation is incomplete",
	MsgKtraceLimits:       "outgoing TCP only, no QUIC; connections opened earlier are in the socket list above; processes started later are not covered",
	MsgKtraceMore:         "{n} more, see --json",
	MsgKtraceSYN:          "SYN ×{n} via {iface}",
	MsgKtraceNoSYN:        "no SYN reached a network interface",
	MsgKtraceReply:        "reply via {iface}",
	MsgKtraceRST:          "RST via {iface}",
	MsgKtraceRetrans:      "{n} retransmits",
	MsgKtraceDrop:         "dropped here ×{n}: {reason}",
	MsgKtraceOtherNetNS:   "other network namespace",
	MsgKtraceAmbiguous:    "two connections claim these addresses: answers are not attributed",
	MsgKtraceNoIface:      "(no interface)",
	MsgKtraceIfaceIndex:   "interface #{n}",
	MsgKtraceTUNEvidence:  "; the kernel confirms it: both the SYN and the SYN-ACK went through {iface}",

	"ktrace.outcome.established": "open",
	"ktrace.outcome.closed":      "closed",
	"ktrace.outcome.reset":       "reset",
	"ktrace.outcome.refused":     "refused",
	"ktrace.outcome.timeout":     "timeout",
	"ktrace.outcome.unreachable": "unreachable",
	"ktrace.outcome.aborted":     "given up early",
	"ktrace.outcome.failed":      "failed",
	"ktrace.outcome.connecting":  "still connecting",
	"ktrace.outcome.unknown":     "unknown",

	"ktrace.reason.not_linux":          "eBPF only exists on Linux",
	"ktrace.reason.helper_not_found":   "the netpath-doctor-ebpf helper was not found",
	"ktrace.reason.helper_untrusted":   "the helper could have been changed by a user other than root",
	"ktrace.reason.version_mismatch":   "the helper and netpath-doctor are different versions",
	"ktrace.reason.no_permission":      "missing permission",
	"ktrace.reason.no_btf":             "the kernel has no type information (BTF)",
	"ktrace.reason.kernel_unsupported": "the kernel lacks something the programs need",
	"ktrace.reason.lockdown":           "kernel lockdown forbids eBPF from reading kernel memory",
	"ktrace.reason.pid_namespace":      "running inside a container (not the initial PID namespace)",
	"ktrace.reason.process_not_found":  "the process does not exist",
	"ktrace.reason.load_failed":        "the programs could not be loaded",
	"ktrace.reason.timeout":            "the helper did not answer in time",
	"ktrace.reason.helper_exited":      "the helper ended early",

	"ktrace.hint.not_linux":          "leave out --ebpf on this platform; the other results are complete",
	"ktrace.hint.helper_not_found":   "install netpath-doctor-ebpf from the same release next to netpath-doctor, or pass --ebpf-helper",
	"ktrace.hint.helper_untrusted":   "as root, only a helper is started that belongs to root, that nobody else can write and that lies in directories only root can change, for example in /opt/netpath-doctor",
	"ktrace.hint.version_mismatch":   "install both programs from the same release",
	"ktrace.hint.no_permission":      "grant the helper what it needs: sudo setcap cap_bpf,cap_perfmon+ep <path of netpath-doctor-ebpf> (undo: sudo setcap -r <path>); it only follows processes of your own user unless run as root",
	"ktrace.hint.no_btf":             "a kernel built with CONFIG_DEBUG_INFO_BTF is required",
	"ktrace.hint.kernel_unsupported": "Linux 6.1 or later is supported; older kernels may work in part",
	"ktrace.hint.lockdown":           "lockdown=confidentiality cannot be combined with --ebpf; lockdown=integrity works",
	"ktrace.hint.pid_namespace":      "run it on the host instead",
	"ktrace.hint.process_not_found":  "check the pid or the name",
	"ktrace.hint.load_failed":        "all other results are unaffected; please report this with the kernel version",
	"ktrace.hint.timeout":            "all other results are unaffected; try again when the machine is less busy",
	"ktrace.hint.helper_exited":      "all other results are unaffected; please report this if it happens again",

	MsgDropHintFirewall: "look for the rule that drops it: sudo nft list ruleset, or sudo iptables-save",
	MsgDropHintRPFilter: "the reply came in on an interface the kernel would not use to reach the sender: with several VPNs, check policy routing and sysctl net.ipv4.conf.*.rp_filter",
	MsgDropHintTC:       "a traffic control filter drops it: tc filter show dev <interface> egress (or ingress)",
	MsgDropHintCgroup:   "an eBPF program attached to the cgroup drops it, often a container or security agent: sudo bpftool cgroup tree",
	MsgDropHintQdisc:    "the send queue of the interface drops it: tc -s qdisc show",
	MsgDropHintNeigh:    "the next hop does not answer ARP / NDP: check ip neigh and whether the gateway is on this network",
	MsgDropHintRoute:    "there is no route any more: check ip route and ip rule",
	MsgDropHintMTU:      "the packet is larger than the path allows: compare the MTU of the interfaces, tunnels need a smaller one",

	"finding.KTRACE_LOCAL_DROP.title":          "this machine dropped the packet itself",
	"finding.KTRACE_LOCAL_DROP.detail":         "{mode} probe to {remote}: the kernel dropped {n} outgoing packet(s) on this machine, reason {reason}, interface {iface}",
	"finding.KTRACE_LOCAL_DROP.detail.ingress": "{mode} probe to {remote}: the reply arrived on {iface}, but the kernel dropped {n} packet(s) on this machine, reason {reason}",

	"finding.KTRACE_SYN_NO_REPLY.title":  "the SYN was handed to a network interface and no answer came back",
	"finding.KTRACE_SYN_NO_REPLY.detail": "{mode} probe to {remote}: {syn} SYN(s) were handed to {egress}; the hooks recorded neither an answer nor a drop on this machine, so the problem is behind that interface or in a path these hooks do not cover",
	"finding.KTRACE_SYN_NO_REPLY.action": "no rule that drops packets in the observed hooks is the cause; look at what {egress} leads to: the program behind a TUN, the gateway, or the remote firewall",

	"finding.KTRACE_RST_RECEIVED.title":  "the connection was refused with a RST",
	"finding.KTRACE_RST_RECEIVED.detail": "{mode} probe to {remote}: the RST came in on {reply}",
	"finding.KTRACE_RST_RECEIVED.action": "on lo nothing listens on that port; on a TUN the program behind it refused the connection; on a physical interface it was the remote host or a firewall on the way",

	"finding.KTRACE_TUN_HANDLED.title":  "a program behind a TUN handles this connection",
	"finding.KTRACE_TUN_HANDLED.detail": "{mode} probe to {remote}: the SYN and the SYN-ACK both went through {egress}. A proxy client and an ordinary VPN look the same here",
	"finding.KTRACE_TUN_HANDLED.action": "a completed handshake does not prove that the remote is reachable; rely on the banner / TLS / HTTP results",

	"finding.KTRACE_ROUTE_MISMATCH.title":  "the connection did not take the predicted route",
	"finding.KTRACE_ROUTE_MISMATCH.detail": "{mode} probe to {remote}: ip route get predicts {predicted}, the SYN really left through {egress}",
	"finding.KTRACE_ROUTE_MISMATCH.action": "compare ip rule with the firewall marks: a rule by mark, user or cgroup is not part of the prediction",

	"finding.KTRACE_DST_REWRITTEN.title":  "the destination was rewritten on this machine",
	"finding.KTRACE_DST_REWRITTEN.detail": "{mode} probe: {requested} was dialled, the connection really went to {actual} via {egress}",
	"finding.KTRACE_DST_REWRITTEN.action": "a transparent proxy (NAT redirect or an eBPF connect hook) is active; check that this is intended",

	"finding.KTRACE_UNAVAILABLE.title":  "no kernel trace, all other checks ran normally",
	"finding.KTRACE_UNAVAILABLE.detail": "{reason} ({err})",

	"finding.PROC_CONN_FAILURES.title":  "connections of this process failed during the observation",
	"finding.PROC_CONN_FAILURES.detail": "{failed} of {total} new connections never came up: {list}",
	"finding.PROC_CONN_FAILURES.action": "run netpath-doctor --ebpf <address:port> for one of them to see where it stops",
}
