package i18n

// This file declares every message key. Keeping the keys in one place (and the
// two catalogues side by side in catalog_en.go / catalog_zh.go) is what makes
// TestCatalogParity and TestPlaceholderParity cheap to maintain.

// ------------------------------------------------------------ lang errors

const (
	// MsgErrLangUnknown reports a `--lang` / NETPATH_LANG value we cannot honour.
	MsgErrLangUnknown MsgID = "err.lang.unknown"
	// MsgErrLangMissing reports a `--lang` flag with no value.
	MsgErrLangMissing MsgID = "err.lang.missing"
)

// ------------------------------------------------------------- cli / usage

const (
	MsgUsageTitle      MsgID = "usage.title"
	MsgUsageUsage      MsgID = "usage.usage"
	MsgUsageLineTarget MsgID = "usage.line.target"
	MsgUsageLinePID    MsgID = "usage.line.pid"
	MsgUsageLineProc   MsgID = "usage.line.proc"
	MsgUsageExamples   MsgID = "usage.examples"
	MsgUsageExample1   MsgID = "usage.example.1"
	MsgUsageExample2   MsgID = "usage.example.2"
	MsgUsageExample3   MsgID = "usage.example.3"
	MsgUsageExample4   MsgID = "usage.example.4"
	MsgUsageExample5   MsgID = "usage.example.5"
	MsgUsageFlags      MsgID = "usage.flags"
)

const (
	MsgFlagPID         MsgID = "flag.pid"
	MsgFlagProc        MsgID = "flag.proc"
	MsgFlagPort        MsgID = "flag.port"
	MsgFlagPath        MsgID = "flag.path"
	MsgFlagJSON        MsgID = "flag.json"
	MsgFlagNoColor     MsgID = "flag.no-color"
	MsgFlagTimeout     MsgID = "flag.timeout"
	MsgFlagWS          MsgID = "flag.ws"
	MsgFlagWSPath      MsgID = "flag.ws-path"
	MsgFlagSSE         MsgID = "flag.sse"
	MsgFlagSSEPath     MsgID = "flag.sse-path"
	MsgFlagSSEHold     MsgID = "flag.sse-hold"
	MsgFlagNoDoH       MsgID = "flag.no-doh"
	MsgFlagDoH         MsgID = "flag.doh"
	MsgFlagNoUDP       MsgID = "flag.no-udp"
	MsgFlagNoHTTP      MsgID = "flag.no-http"
	MsgFlagNoTLS       MsgID = "flag.no-tls"
	MsgFlagTLS         MsgID = "flag.tls"
	MsgFlagInsecure    MsgID = "flag.insecure"
	MsgFlagVerbose     MsgID = "flag.v"
	MsgFlagVersion     MsgID = "flag.version"
	MsgFlagFakeIPRange MsgID = "flag.fakeip-range"
	MsgFlagMaxIPs      MsgID = "flag.max-ips"
	MsgFlagRedact      MsgID = "flag.redact"
	MsgFlagShare       MsgID = "flag.share"
	MsgFlagLang        MsgID = "flag.lang"
	MsgFlagEBPF        MsgID = "flag.ebpf"
	MsgFlagEBPFHelper  MsgID = "flag.ebpf-helper"
	MsgFlagWatch       MsgID = "flag.watch"
)

const (
	// MsgErrNeedTarget is emitted when no target and no --pid/--proc was given.
	MsgErrNeedTarget MsgID = "err.need-target"
	// MsgErrParseURL reports an unparsable target URL.
	MsgErrParseURL MsgID = "err.parse-url"
	// MsgErrEmptyTarget reports a blank target.
	MsgErrEmptyTarget MsgID = "err.empty-target"
	// MsgErrDoHParse reports an unparsable --doh endpoint.
	MsgErrDoHParse MsgID = "err.doh.parse"
	// MsgErrDoHScheme reports a non-https --doh endpoint.
	MsgErrDoHScheme MsgID = "err.doh.scheme"
	// MsgErrDoHResolve reports a --doh host that cannot be resolved.
	MsgErrDoHResolve MsgID = "err.doh.resolve"
	// MsgErrProcNotFound reports --proc matching no process.
	MsgErrProcNotFound MsgID = "err.proc.not-found"
	// MsgErrWatchUsage and friends reject flag combinations without effect.
	MsgErrWatchUsage      MsgID = "err.watch.usage"
	MsgErrWatchRange      MsgID = "err.watch.range"
	MsgErrEBPFNeedsWatch  MsgID = "err.ebpf.needs-watch"
	MsgErrHelperNeedsEBPF MsgID = "err.ebpf-helper.needs-ebpf"
	// MsgSkipDirectTCPFailed explains probes skipped after a dead direct path.
	MsgSkipDirectTCPFailed MsgID = "skip.direct-tcp-failed"
	// MsgSkipPlaintextPort explains a TLS probe skipped on a plaintext port.
	MsgSkipPlaintextPort MsgID = "skip.plaintext-port"
	// MsgSkipProcModeNoDNS explains the absent DNS stage in process mode.
	MsgSkipProcModeNoDNS MsgID = "skip.proc-mode-no-dns"
)

// ------------------------------------------------------- diagnose helpers

const (
	MsgAttrOwnerUnknown  MsgID = "attr.owner.unknown"
	MsgAttrOwnerLoopback MsgID = "attr.owner.loopback"
	MsgAttrOwnerPhysical MsgID = "attr.owner.physical"
	MsgAttrOwnerNoDaemon MsgID = "attr.owner.no-daemon"
	MsgAttrBasisNoIface  MsgID = "attr.basis.no-iface"
	MsgAttrBasisNoInfer  MsgID = "attr.basis.no-infer"
	MsgAttrBasisIface    MsgID = "attr.basis.iface"
	MsgAttrBasisFakeIP   MsgID = "attr.basis.fakeip-range"
	MsgAttrBasisFDInfo   MsgID = "attr.basis.fdinfo"
	MsgAttrBasisSvcTails MsgID = "attr.basis.service-tailscale"
	MsgAttrBasisSvcOther MsgID = "attr.basis.service-other"
	MsgAttrBasisSep      MsgID = "attr.basis.sep"
	MsgListSep           MsgID = "list.sep"
	MsgEgressDefault     MsgID = "egress.default"
	MsgVerdictCrit       MsgID = "verdict.crit"
	MsgVerdictWarn       MsgID = "verdict.warn"
	MsgVerdictOK         MsgID = "verdict.ok"
	MsgDNSFakeIPBase     MsgID = "dns.fakeip.base"
	MsgDNSFakeIPHealthy  MsgID = "dns.fakeip.healthy"
	MsgDNSFakeIPUnprobed MsgID = "dns.fakeip.unprobed"
	MsgDNSFakeIPActDef   MsgID = "dns.fakeip.action.default"
	MsgDNSFakeIPActCrit  MsgID = "dns.fakeip.action.crit"
	MsgDNSFakeIPActUnpr  MsgID = "dns.fakeip.action.unprobed"
	MsgDNSHijackHealthy  MsgID = "dns.hijack.healthy"
	MsgDNSHijackUnprobed MsgID = "dns.hijack.unprobed"
)

// -------------------------------------------------------------- render

const (
	MsgRenderTarget   MsgID = "render.target"
	MsgRenderMode     MsgID = "render.mode"
	MsgRenderFindings MsgID = "render.findings"
	MsgRenderVerdict  MsgID = "render.verdict"
	MsgRenderDuration MsgID = "render.duration"
	MsgRenderNone     MsgID = "render.none"

	MsgSectionProcess  MsgID = "section.process"
	MsgSectionEnv      MsgID = "section.env"
	MsgSectionSysProxy MsgID = "section.sysproxy"
	MsgSectionAgents   MsgID = "section.agents"
	MsgSectionDNS      MsgID = "section.dns"
	MsgSectionRoute    MsgID = "section.route"
	MsgSectionIface    MsgID = "section.iface"
	MsgSectionTCP      MsgID = "section.tcp"
	MsgSectionKtrace   MsgID = "section.ktrace"
	MsgSectionBanner   MsgID = "section.banner"
	MsgSectionTLS      MsgID = "section.tls"
	MsgSectionHTTP     MsgID = "section.http"
	MsgSectionWS       MsgID = "section.ws"
	MsgSectionSSE      MsgID = "section.sse"

	MsgProcNotBound     MsgID = "render.proc.not-bound"
	MsgProcReadFailed   MsgID = "render.proc.read-failed"
	MsgProcNoSockets    MsgID = "render.proc.no-sockets"
	MsgProcNoteFakeIP   MsgID = "render.proc.note.fakeip"
	MsgProcNoteCGNAT    MsgID = "render.proc.note.cgnat"
	MsgProcNoteLoopback MsgID = "render.proc.note.loopback"

	MsgAgentsNone     MsgID = "render.agents.none"
	MsgEnvNone        MsgID = "render.env.none"
	MsgEnvNoteFakeIP  MsgID = "render.env.note.fakeip"
	MsgSysProxyNoPlat MsgID = "render.sysproxy.unsupported"
	MsgSysProxyAllOff MsgID = "render.sysproxy.all-off"

	MsgDNSUpstream    MsgID = "render.dns.upstream"
	MsgDNSNoRecord    MsgID = "render.dns.no-record"
	MsgDNSFakeIPLabel MsgID = "render.dns.fakeip"
	MsgDNSHijackLabel MsgID = "render.dns.hijack"
	MsgDNSReference   MsgID = "render.dns.reference"

	MsgRouteNoAddr      MsgID = "render.route.no-address"
	MsgRouteQueryFailed MsgID = "render.route.query-failed"
	MsgRouteOnLink      MsgID = "render.route.on-link"
	MsgRouteFakeIPGW    MsgID = "render.route.fakeip-gateway"

	MsgIfaceNone       MsgID = "render.iface.none"
	MsgIfaceNoteFakeIP MsgID = "render.iface.note.fakeip-tun"
	MsgIfaceNoteTails  MsgID = "render.iface.note.tailscale"
	MsgIfaceNoteTUN    MsgID = "render.iface.note.tun"
	MsgIfaceNotePhys   MsgID = "render.iface.note.physical"
	MsgIfaceOwner      MsgID = "render.iface.owner"
	MsgIfaceBasis      MsgID = "render.iface.basis"

	MsgTCPNotRun      MsgID = "render.tcp.not-run"
	MsgTCPLabelDirect MsgID = "render.tcp.label.direct"
	MsgTCPLabelProxy  MsgID = "render.tcp.label.proxy"
	MsgTCPFail        MsgID = "render.tcp.fail"
	MsgTCPOK          MsgID = "render.tcp.ok"
	MsgTCPLocalAgent  MsgID = "render.tcp.local-agent"
	MsgTCPRTTTarget   MsgID = "render.tcp.rtt.target"
	MsgTCPRTTProxy    MsgID = "render.tcp.rtt.proxy"

	MsgBannerNotApply MsgID = "render.banner.not-applicable"
	MsgBannerReceived MsgID = "render.banner.received"
	MsgBannerNone     MsgID = "render.banner.none"

	MsgTLSNotRun  MsgID = "render.tls.not-run"
	MsgTLSSkipped MsgID = "render.tls.skipped"
	MsgTLSFail    MsgID = "render.tls.fail"

	MsgHTTPNotRun MsgID = "render.http.not-run"
	MsgHTTPFail   MsgID = "render.http.fail"

	MsgWSDisabled  MsgID = "render.ws.disabled"
	MsgWSFail      MsgID = "render.ws.fail"
	MsgWSNoUpgrade MsgID = "render.ws.no-upgrade"

	MsgSSEDisabled MsgID = "render.sse.disabled"
	MsgSSEFail     MsgID = "render.sse.fail"
	MsgSSEReceived MsgID = "render.sse.received"
	MsgSSEAlive    MsgID = "render.sse.alive"
)

// -------------------------------------------------------- kernel trace

const (
	MsgKtraceOff          MsgID = "ktrace.off"
	MsgKtracePartial      MsgID = "ktrace.partial"
	MsgKtraceLost         MsgID = "ktrace.lost"
	MsgKtraceUnparsed     MsgID = "ktrace.unparsed"
	MsgKtraceWatch        MsgID = "ktrace.watch"
	MsgKtraceNoFlows      MsgID = "ktrace.no-flows"
	MsgKtraceNoFlowsMaybe MsgID = "ktrace.no-flows.incomplete"
	MsgKtraceLimits       MsgID = "ktrace.limits"
	MsgKtraceMore         MsgID = "ktrace.more"
	MsgKtraceSYN          MsgID = "ktrace.flow.syn"
	MsgKtraceNoSYN        MsgID = "ktrace.flow.no-syn"
	MsgKtraceReply        MsgID = "ktrace.flow.reply"
	MsgKtraceRST          MsgID = "ktrace.flow.rst"
	MsgKtraceRetrans      MsgID = "ktrace.flow.retransmits"
	MsgKtraceDrop         MsgID = "ktrace.flow.drop"
	MsgKtraceOtherNetNS   MsgID = "ktrace.flow.other-netns"
	MsgKtraceAmbiguous    MsgID = "ktrace.flow.ambiguous"
	MsgKtraceNoIface      MsgID = "ktrace.no-iface"
	MsgKtraceIfaceIndex   MsgID = "ktrace.iface-index"
	MsgKtraceTUNEvidence  MsgID = "ktrace.tun-evidence"

	MsgDropHintFirewall MsgID = "ktrace.drop.firewall"
	MsgDropHintRPFilter MsgID = "ktrace.drop.rpfilter"
	MsgDropHintTC       MsgID = "ktrace.drop.tc"
	MsgDropHintCgroup   MsgID = "ktrace.drop.cgroup"
	MsgDropHintQdisc    MsgID = "ktrace.drop.qdisc"
	MsgDropHintNeigh    MsgID = "ktrace.drop.neigh"
	MsgDropHintRoute    MsgID = "ktrace.drop.route"
	MsgDropHintMTU      MsgID = "ktrace.drop.mtu"
)

// --------------------------------------------------------------- probe

const (
	MsgProbeDNSIPLiteral      MsgID = "probe.dns.ip-literal"
	MsgProbeDNSHijackRef      MsgID = "probe.dns.hijack.fakeip-ref"
	MsgProbeDNSHijackFakeIP   MsgID = "probe.dns.hijack.fakeip"
	MsgProbeDNSHijackMismatch MsgID = "probe.dns.hijack.mismatch"

	MsgProbeTLSMITMIssuer    MsgID = "probe.tls.mitm.issuer"
	MsgProbeTLSMITMSelfSign  MsgID = "probe.tls.mitm.self-signed"
	MsgProbeTLSMITMUnknownCA MsgID = "probe.tls.mitm.unknown-authority"

	MsgProbeWSNoUpgrade      MsgID = "probe.ws.no-upgrade"
	MsgProbeWSAcceptMismatch MsgID = "probe.ws.accept-mismatch"
	MsgProbeWSFrame          MsgID = "probe.ws.frame"
	MsgProbeWSNoFrame        MsgID = "probe.ws.no-frame"

	MsgProbeSSEHTTP4xx      MsgID = "probe.sse.http-4xx"
	MsgProbeSSENotStream    MsgID = "probe.sse.not-stream"
	MsgProbeSSEClosed       MsgID = "probe.sse.closed"
	MsgProbeSSEReadFail     MsgID = "probe.sse.read-fail"
	MsgProbeSSEEventsClosed MsgID = "probe.sse.events-closed"
	MsgProbeSSEEventsOpen   MsgID = "probe.sse.events-open"
	MsgProbeSSENoEventsOpen MsgID = "probe.sse.no-events-open"
	MsgProbeSSENoEvents     MsgID = "probe.sse.no-events"

	MsgProbeProxyAuth MsgID = "probe.tcp.proxy-auth"
)
