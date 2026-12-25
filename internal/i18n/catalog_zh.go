package i18n

// zhCatalog is the Simplified Chinese message catalogue. It mirrors enCatalog
// key for key and placeholder for placeholder — TestCatalogParity and
// TestPlaceholderParity enforce it.
var zhCatalog = map[MsgID]string{
	// ------------------------------------------------------------ lang errors
	MsgErrLangUnknown: "{source} 的语言取值 {value} 无法识别（支持：en、zh）",
	MsgErrLangMissing: "--lang 需要一个取值（支持：en、zh）",

	// ------------------------------------------------------------------- usage
	MsgUsageTitle:      "netpath-doctor — 多代理共存下的 AI 工具链网络诊断器",
	MsgUsageUsage:      "用法:",
	MsgUsageLineTarget: "  netpath-doctor [flags] <domain | host:port | url>",
	MsgUsageLinePID:    "  netpath-doctor --pid <pid>",
	MsgUsageLineProc:   "  netpath-doctor --proc <name>",
	MsgUsageExamples:   "示例:",
	MsgUsageExample1:   "  netpath-doctor api.anthropic.com",
	MsgUsageExample2:   "  netpath-doctor github.com:22",
	MsgUsageExample3:   "  netpath-doctor --ws --sse https://api.openai.com/v1",
	MsgUsageExample4:   "  netpath-doctor --json api.anthropic.com",
	MsgUsageExample5:   "  netpath-doctor --proc opencode",
	MsgUsageFlags:      "Flags:",

	// ------------------------------------------------------------------- flags
	MsgFlagPID:         "检查某个运行中进程的套接字，而不是检查一个目标",
	MsgFlagProc:        "检查命令行包含该名称的所有进程",
	MsgFlagPort:        "目标端口（默认 443，或取自 host:port / URL）",
	MsgFlagPath:        "HTTP / WS / SSE 探测使用的 HTTP 路径",
	MsgFlagJSON:        "输出机器可读的 JSON",
	MsgFlagNoColor:     "关闭 ANSI 颜色",
	MsgFlagTimeout:     "每一层的超时时间",
	MsgFlagWS:          "探测 WebSocket 升级",
	MsgFlagWSPath:      "WebSocket 探测使用的路径",
	MsgFlagSSE:         "探测 server-sent-events 流",
	MsgFlagSSEPath:     "SSE 探测使用的路径",
	MsgFlagSSEHold:     "SSE 流保持打开的时长",
	MsgFlagNoDoH:       "跳过带鉴权的 DoH 参考解析",
	MsgFlagDoH:         "自定义 DoH 端点，例如 https://1.1.1.1/dns-query（可用逗号重复）",
	MsgFlagNoUDP:       "跳过对已配置 nameserver 的裸 UDP 查询",
	MsgFlagNoHTTP:      "跳过 HTTP/1.1 与 HTTP/2 探测",
	MsgFlagNoTLS:       "即使在 TLS 端口上也强制按明文探测",
	MsgFlagTLS:         "即使在非标准端口上也强制做 TLS 探测",
	MsgFlagInsecure:    "探测时跳过 TLS 证书校验",
	MsgFlagVerbose:     "详细输出",
	MsgFlagVersion:     "打印版本并退出",
	MsgFlagFakeIPRange: "额外视为 fake-IP 的 CIDR（逗号分隔）",
	MsgFlagMaxIPs:      "追踪多少个解析出的地址",
	MsgFlagRedact:      "脱敏输出：抹除内网/公网 IP、用户名、家目录、MAC、启动参数与私有主机名，便于分享",
	MsgFlagShare:       "--redact 的别名",
	MsgFlagLang:        "输出语言：en 或 zh（默认自动检测，兜底为 en）",

	// ----------------------------------------------------------- cli messages
	MsgErrNeedTarget:       "需要一个目标（域名 / host:port / URL），或使用 --pid / --proc",
	MsgErrParseURL:         "无法解析 URL {url}：{err}",
	MsgErrEmptyTarget:      "目标为空",
	MsgErrDoHParse:         "无法解析 DoH 端点 {url}：{err}",
	MsgErrDoHScheme:        "DoH 端点必须是 https://，得到 {url}",
	MsgErrDoHResolve:       "无法解析 DoH 端点主机 {host}：{err}",
	MsgErrProcNotFound:     "没有找到命令行包含 {name} 的进程",
	MsgSkipDirectTCPFailed: "直连 TCP 已失败（{err}），跳过同样走直连的探测",
	MsgSkipPlaintextPort:   "端口 {port} 按明文处理（--tls 可强制）",
	MsgSkipProcModeNoDNS:   "进程模式不做解析",

	// ------------------------------------------------------- diagnose helpers
	MsgAttrOwnerUnknown:  "未知",
	MsgAttrOwnerLoopback: "内核回环",
	MsgAttrOwnerPhysical: "物理网卡",
	MsgAttrOwnerNoDaemon: "未知（未发现匹配的守护进程）",
	MsgAttrBasisNoIface:  "没有网卡信息",
	MsgAttrBasisNoInfer:  "无法从地址/名称推断归属",
	MsgAttrBasisIface:    "网卡 {name} kind={kind}",
	MsgAttrBasisFakeIP:   "地址/网关落在 fake-ip 段",
	MsgAttrBasisFDInfo:   "{source} 显示 iff: {name}，由 pid {pid}（{comm}）持有",
	MsgAttrBasisSvcTails: "系统网络服务含 Tailscale",
	MsgAttrBasisSvcOther: "系统网络服务含 {service}",
	MsgAttrBasisSep:      "；",
	MsgListSep:           "；",
	MsgEgressDefault:     "出口网卡",
	MsgVerdictCrit:       "链路存在 {n} 个阻断性问题：{codes}",
	MsgVerdictWarn:       "链路可用，但有 {n} 个风险点：{codes}",
	MsgVerdictOK:         "链路正常，未发现劫持、冲突或阻断",

	MsgDNSFakeIPBase:     "{host} 解析到 {ips}（{reason}）",
	MsgDNSFakeIPHealthy:  "；但应用层已打通，说明代理确实把这条连接转发到了真实服务器",
	MsgDNSFakeIPUnprobed: "；当前未执行应用层探测，真实远端连通性尚未在应用层验证",
	MsgDNSFakeIPActDef:   "确认这是有意的 fake-ip TUN 模式；若非预期，请在代理客户端里关闭 TUN / fake-ip",
	MsgDNSFakeIPActCrit:  "fake-ip 与真实解析不一致，且应用层没有响应：优先怀疑目标不可达，或非 HTTP 端口（SSH/数据库）被 TUN 吞掉",
	MsgDNSFakeIPActUnpr:  "确认这是有意的 fake-ip TUN 模式；如需验证端到端连通性，请启用对应应用层探针或对比同域名 443 端口",
	MsgDNSHijackHealthy:  "；应用层仍然打通，劫持目前没有造成实际故障",
	MsgDNSHijackUnprobed: "；当前未执行应用层探测，尚不能判定该 fake-IP 劫持是否造成阻断",

	// ------------------------------------------------------------------ render
	MsgRenderTarget:   "目标  ",
	MsgRenderMode:     "模式  ",
	MsgRenderFindings: "诊断结论",
	MsgRenderVerdict:  "总结  ",
	MsgRenderDuration: "耗时 {ms}ms",
	MsgRenderNone:     "(无)",

	MsgSectionProcess:  "进程",
	MsgSectionEnv:      "环境变量代理",
	MsgSectionSysProxy: "系统代理",
	MsgSectionAgents:   "接管进程",
	MsgSectionDNS:      "DNS 解析链",
	MsgSectionRoute:    "路由命中",
	MsgSectionIface:    "出口网卡",
	MsgSectionTCP:      "TCP 三次握手",
	MsgSectionBanner:   "应用层首包",
	MsgSectionTLS:      "TLS 握手",
	MsgSectionHTTP:     "HTTP/1.1 & HTTP/2",
	MsgSectionWS:       "WebSocket 升级",
	MsgSectionSSE:      "SSE 流式保活",

	MsgProcNotBound:     "target 模式不绑定进程（用 --pid / --proc 可定位具体进程）",
	MsgProcReadFailed:   "读取失败：{err}",
	MsgProcNoSockets:    "当前没有打开的网络套接字",
	MsgProcNoteFakeIP:   "⚠ fake-IP（被 TUN 接管）",
	MsgProcNoteCGNAT:    "Tailscale / overlay",
	MsgProcNoteLoopback: "本机回环",

	MsgAgentsNone:     "未发现已知的代理 / VPN 守护进程",
	MsgEnvNone:        "未设置 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY → 进程直连",
	MsgEnvNoteFakeIP:  "✗ 代理地址本身是 fake-IP",
	MsgSysProxyNoPlat: "该平台没有统一的系统代理配置",
	MsgSysProxyAllOff: "系统代理全部关闭（HTTP/HTTPS/SOCKS/PAC）",

	MsgDNSUpstream:    "上游 nameserver: {ns}",
	MsgDNSNoRecord:    "(无记录)",
	MsgDNSFakeIPLabel: "FAKE-IP：",
	MsgDNSHijackLabel: "HIJACK：",
	MsgDNSReference:   "参考（{via}）：{ips}",

	MsgRouteNoAddr:      "没有可查询的地址",
	MsgRouteQueryFailed: "查询 {addr} 失败：{err}",
	MsgRouteOnLink:      "gateway (on-link, 直连)",
	MsgRouteFakeIPGW:    "fake-IP 网关",

	MsgIfaceNone:       "没有网卡信息",
	MsgIfaceNoteFakeIP: "fake-IP TUN",
	MsgIfaceNoteTails:  "Tailscale / overlay",
	MsgIfaceNoteTUN:    "TUN",
	MsgIfaceNotePhys:   "物理网卡",
	MsgIfaceOwner:      "归属：{owner}",
	MsgIfaceBasis:      "依据：{basis}",

	MsgTCPNotRun:      "未执行",
	MsgTCPLabelDirect: "直连 direct",
	MsgTCPLabelProxy:  "经代理 proxy({kind})",
	MsgTCPFail:        "{label} 失败",
	MsgTCPOK:          "{label}  OK",
	MsgTCPLocalAgent:  "对端是 fake-IP：握手由本机 TUN/代理应答，真实远端尚未验证",
	MsgTCPRTTTarget:   "内核 TCP_INFO：rtt {rtt}ms，重传 {retrans} 次（本套接字到拨号地址）",
	MsgTCPRTTProxy:    "内核 TCP_INFO：rtt {rtt}ms，重传 {retrans} 次（本套接字到代理这一跳，不是目标）",

	MsgBannerNotApply: "端口不适用（服务端不先发言，或已走 TLS）",
	MsgBannerReceived: "收到 {bytes} 字节",
	MsgBannerNone:     "没有收到任何应用层数据",

	MsgTLSNotRun:  "未执行",
	MsgTLSSkipped: "跳过：{reason}",
	MsgTLSFail:    "握手失败",

	MsgHTTPNotRun: "未执行",
	MsgHTTPFail:   "{label} 失败",

	MsgWSDisabled:  "未启用（--ws 开启）",
	MsgWSFail:      "升级失败",
	MsgWSNoUpgrade: "HTTP {status}，未升级",

	MsgSSEDisabled: "未启用（--sse 开启）",
	MsgSSEFail:     "探测失败",
	MsgSSEReceived: "收到 {events} 个事件，首事件 {first}ms",
	MsgSSEAlive:    "流在 {ms}ms 时仍打开",

	// ------------------------------------------------------------------- probe
	MsgProbeDNSIPLiteral:      "目标是 IP 字面量，不涉及 DNS",
	MsgProbeDNSHijackRef:      "系统解析返回 fake-IP {ip}（{reason}），而 {via} 返回真实地址 {ips}",
	MsgProbeDNSHijackFakeIP:   "系统解析返回 fake-IP {ip}（{reason}）",
	MsgProbeDNSHijackMismatch: "系统解析与 {via} 结果不一致（可能为 CDN 就近调度差异）",

	MsgProbeTLSMITMIssuer:    "证书 Issuer/Subject 含 {hint}，疑似中间人拦截",
	MsgProbeTLSMITMSelfSign:  "服务端证书为自签名（Subject == Issuer）",
	MsgProbeTLSMITMUnknownCA: "证书链无法链接到系统信任根（UnknownAuthority），疑似企业防火墙/抓包工具替换证书",

	MsgProbeWSNoUpgrade:      "服务端没有升级（HTTP {status}）",
	MsgProbeWSAcceptMismatch: "Sec-WebSocket-Accept 校验失败",
	MsgProbeWSFrame:          "已收到 {frame}",
	MsgProbeWSNoFrame:        "已升级，1.5s 内没有服务端帧",

	MsgProbeSSEHTTP4xx:      "HTTP {status}：链路已打通，但该路径不提供 SSE（通常是缺少鉴权或路径不对）",
	MsgProbeSSENotStream:    "响应不是 text/event-stream",
	MsgProbeSSEClosed:       "流被服务端关闭",
	MsgProbeSSEReadFail:     "读取事件流失败：{err}",
	MsgProbeSSEEventsClosed: "收到 {events} 个事件，但流在 {hold} 内被服务端关闭",
	MsgProbeSSEEventsOpen:   "收到 {events} 个事件，流在 {hold} 内保持打开",
	MsgProbeSSENoEventsOpen: "未收到事件，但流在 {hold} 内保持打开（保活正常）",
	MsgProbeSSENoEvents:     "未在 {hold} 内收到任何事件",

	MsgProbeProxyAuth: "proxy CONNECT 返回 {status}（代理需要认证，请在代理 URL 里带上 user:password）",

	// ---------------------------------------------------------------- findings
	// env
	"finding.ENV_PROXY_SET.title":  "环境变量里配置了代理",
	"finding.ENV_PROXY_SET.detail": `HTTP_PROXY="{http}" HTTPS_PROXY="{https}" ALL_PROXY="{all}" NO_PROXY="{noproxy}"（来源变量：{keys}）`,
	"finding.ENV_PROXY_SET.action": "确认这个代理端口确实是当前 TUN/系统代理的入口，否则会形成二次代理",

	"finding.ENV_PROXY_NONE.title":  "环境变量未设置代理",
	"finding.ENV_PROXY_NONE.detail": "HTTP_PROXY / HTTPS_PROXY / ALL_PROXY 均未设置，进程将直连目标",

	"finding.ENV_PROXY_ROOT_LISTENER.title":  "环境变量代理端口可达（监听进程非特权不可见）",
	"finding.ENV_PROXY_ROOT_LISTENER.detail": "{raw} 指向 {host}:{port}：非特权 lsof 看不到监听者，但 TCP 探活成功。监听进程很可能以 root/system 权限运行（Surge / Clash Verge Service Mode 的常见形态）",
	"finding.ENV_PROXY_ROOT_LISTENER.action": "无需处理；想看到监听进程请用 sudo 重跑，或用 --pid/--proc 直接检查代理进程",

	"finding.ENV_PROXY_DEAD.title":  "环境变量代理端口不可用",
	"finding.ENV_PROXY_DEAD.detail": "{raw} 指向 {host}:{port}，该端口既没有可见监听者，TCP 探活也被拒绝/超时（可能是代理进程已退出，或被 Fake-IP TUN 吞掉）",
	"finding.ENV_PROXY_DEAD.action": "重启代理客户端，或从环境变量里移除该代理",

	"finding.ENV_PROXY_FAKEIP.title":  "环境变量代理地址本身是 fake-IP",
	"finding.ENV_PROXY_FAKEIP.detail": "{raw} 的主机部分是 {host}，属于 fake-IP 段，连它都会先被 TUN 接管",
	"finding.ENV_PROXY_FAKEIP.action": "把代理地址改成 127.0.0.1:<端口> 或真实 IP",

	"finding.ENV_PROXY_NO_LOCALHOST_BYPASS.title":  "NO_PROXY 未覆盖 localhost",
	"finding.ENV_PROXY_NO_LOCALHOST_BYPASS.detail": `NO_PROXY="{noproxy}" 不包含 localhost/127.0.0.1，本机服务（MCP server、本地模型、IDE 守护进程）会被送进代理`,
	"finding.ENV_PROXY_NO_LOCALHOST_BYPASS.action": "在 NO_PROXY 里加上 127.0.0.1,localhost,::1",

	"finding.ENV_AND_SYSTEM_PROXY.title":  "系统代理与环境变量代理同时生效",
	"finding.ENV_AND_SYSTEM_PROXY.detail": "系统代理 HTTP={http} HTTPS={https} SOCKS={socks}；环境变量 {keys}。两条链路可能指向不同出口，产生双跳或回环",
	"finding.ENV_AND_SYSTEM_PROXY.action": "只保留一条代理链路",

	// agents
	"finding.AGENTS_RUNNING.title":  "本机运行中的网络接管类进程",
	"finding.AGENTS_RUNNING.detail": "{agents}",

	"finding.MULTI_AGENT.title":  "多个网络代理/VPN 同时在线",
	"finding.MULTI_AGENT.detail": "检测到 {n} 类接管进程（{kinds}）。多张 TUN 同时持有默认路由时，后安装的会静默抢走流量，且非 HTTP 端口最容易被吞",
	"finding.MULTI_AGENT.action": "排障时先只保留一个代理，逐一验证",

	"finding.EGRESS_OWNER.title":  "出口网卡归属",
	"finding.EGRESS_OWNER.detail": "{iface} 归属 {owner}（pid {pid}，置信度 {confidence}；依据：{basis}）",

	// dns
	"finding.DNS_SKIPPED.title": "目标已是 IP，无需解析",

	"finding.DNS_FAKEIP.title":  "DNS 返回 fake-IP",
	"finding.DNS_FAKEIP.detail": "{host} 解析到 {ips}（{reason}）",
	"finding.DNS_FAKEIP.action": "确认这是有意的 fake-ip TUN 模式；若非预期，请在代理客户端里关闭 TUN / fake-ip",

	"finding.DNS_HIJACKED.title":  "DNS 解析被劫持",
	"finding.DNS_HIJACKED.action": "对比 DoH 参考答案；若仅系统解析是 fake-IP，则劫持发生在本地代理而非网络",

	"finding.DNS_NO_REFERENCE.title":  "未能取得 DoH 参考答案",
	"finding.DNS_NO_REFERENCE.detail": "所有 DoH 端点都失败，无法判定解析是否被污染（可能是本机封锁了 1.1.1.1/8.8.8.8:443，或网络需要代理才能出网）",
	"finding.DNS_NO_REFERENCE.action": "可加 --no-doh 关闭，或用 --doh 指定可达的 DoH 端点",

	"finding.DNS_UDP_INTERCEPTED.title":  "直连公共 DNS 的 UDP 53 也被改写",
	"finding.DNS_UDP_INTERCEPTED.detail": "对 {n} 个上游 nameserver 直接发 UDP 53 查询，全部返回 fake-IP，说明劫持发生在网络层（TUN 透明拦截），而不是 resolver 配置",
	"finding.DNS_UDP_INTERCEPTED.action": "这是透明代理的正常表现；但意味着任何绕过 TUN 的工具都会拿到错误地址",

	"finding.DNS_DUALSTACK_SPLIT.title":  "DNS 同时返回 fake-IPv4 与真实公网 IPv6",
	"finding.DNS_DUALSTACK_SPLIT.detail": "{host} 的 A 记录是 fake-IP {fake}，而 AAAA 记录是真实公网地址 {real}。优先 IPv6 的客户端会绕过代理 TUN 直连，典型表现是超时、被阻断或出口 IP 与预期不符",
	"finding.DNS_DUALSTACK_SPLIT.action": "在代理客户端里开启 IPv6 接管 / IPv6 fake-ip 段，或为该域名配置固定规则；否则为客户端关闭 IPv6 优先",

	// route
	"finding.ROUTE_QUERY_FAILED.title": "路由查询失败",

	"finding.ROUTE_CATCHALL_TUN.title":  "存在全流量接管路由",
	"finding.ROUTE_CATCHALL_TUN.detail": "路由表里有 {n} 条聚合路由（最短 /{prefix}）把公网地址空间指向隧道设备 {ifaces}——代理客户端用这种方式抢走默认路由。目标 {queried} 当前命中 {hit}，出接口 {iface}",
	"finding.ROUTE_CATCHALL_TUN.action": "若只想让浏览器走代理，请在代理客户端里改用规则模式而不是 TUN 全局接管",

	"finding.ROUTE_GATEWAY_FAKEIP.title":  "下一跳网关是 fake-IP 地址",
	"finding.ROUTE_GATEWAY_FAKEIP.detail": "route get {queried} 的网关是 {gateway}（fake-IP 段），这是 TUN 设备的典型形态",

	"finding.POLICY_ROUTING.title":  "检测到非默认策略路由（ip rule）",
	"finding.POLICY_ROUTING.detail": "{n} 条非默认 ip rule：{rules}。Tailscale（table 52）与 Clash/mihomo（fwmark → TUN 表）都用策略路由把流量导进各自的表",
	"finding.POLICY_ROUTING.action": "排障时先确认每张表属于哪个客户端；两条策略路由叠加时，后生效的会静默抢走流量",

	"finding.PORT_NONHTTP_ON_TUN.title":  "非 HTTP 端口正经过 fake-IP TUN",
	"finding.PORT_NONHTTP_ON_TUN.detail": "目标端口 {port} 不是 HTTP/HTTPS 常用端口，而 {host} 的流量已经被 {iface} 接管（{ips} 是 fake-IP）。绝大多数代理客户端只对 80/443 做完整的转发与规则匹配，其它端口可能被本地应答后直接丢弃",
	"finding.PORT_NONHTTP_ON_TUN.action": "用 `--port 443` 对比同一域名的 HTTPS：若 443 正常而该端口卡住，就是 TUN 吞端口；为该端口加 DIRECT 规则即可绕过",

	// tcp
	"finding.TCP_DIRECT_BLOCKED_PROXY_OK.title":  "直连 TCP 被阻断（预期内：经环境变量代理出网）",
	"finding.TCP_DIRECT_BLOCKED_PROXY_OK.detail": "直连 {host}:{port} 失败：{err}；但经环境变量代理的链路（TCP 隧道 + TLS/HTTP）已经打通，这是纯代理出网环境的正常形态",
	"finding.TCP_DIRECT_BLOCKED_PROXY_OK.action": "无需处理；若确实需要直连，请检查代理客户端的 DIRECT 规则与本机防火墙",

	"finding.TCP_FAIL.title":  "TCP 握手失败（{mode}）",
	"finding.TCP_FAIL.detail": "连接 {host}:{port} 失败：{err}",
	"finding.TCP_FAIL.action": "确认目标端口、代理规则与防火墙策略",

	"finding.TCP_ANSWERED_LOCALLY.title":  "TCP 握手由本地 TUN/代理应答",
	"finding.TCP_ANSWERED_LOCALLY.detail": "目标地址 {ip} 是 fake-IP，{mode} 握手的 SYN 由本机 utun/代理直接应答（{ms}ms），真实远端是否可达尚未验证",
	"finding.TCP_ANSWERED_LOCALLY.action": "TCP 成功不代表链路通；必须继续看应用层（banner / TLS / HTTP）",

	"finding.TCP_VIA_ENV_PROXY.title":  "经环境变量代理建连成功",
	"finding.TCP_VIA_ENV_PROXY.detail": "通过 {proxy} ({kind}) 建立到 {host}:{port} 的隧道，耗时 {ms}ms",

	// banner / l7
	"finding.L7_BANNER_SKIPPED.title": "跳过应用层首包读取",

	"finding.L7_BANNER_OK.title":  "应用层有响应",
	"finding.L7_BANNER_OK.detail": "端口 {port} 返回 {bytes} 字节：{preview}",

	"finding.L7_SWALLOWED.title":  "TCP 建立后应用层无响应（连接被吞）",
	"finding.L7_SWALLOWED.detail": "端口 {port} 握手成功但 {ms}ms 内没有任何应用层数据：{err}。这是 Fake-IP TUN / 本地代理接管非 HTTP 端口的典型症状——代理只做了 TCP 应答，没有把流量真正转发出去",
	"finding.L7_SWALLOWED.action": "在代理客户端里把该端口/该域名加入 DIRECT 规则，或改用不接管 TUN 的模式；也可用 --port 443 对比同域名的 HTTPS 是否正常",

	"finding.L7_BANNER_FAIL.title":  "应用层读取失败",
	"finding.L7_BANNER_FAIL.detail": "端口 {port}：{err}",

	// tls
	"finding.TLS_VIA_PROXY_FAIL.title":  "经环境变量代理的 TLS 握手失败",
	"finding.TLS_VIA_PROXY_FAIL.action": "代理隧道已建立但握手失败：检查代理是否对该域名做了 MITM/拦截规则，或目标本身不可达",

	"finding.TLS_SKIPPED.title": "跳过 TLS 探测",

	"finding.TLS_DIRECT_BLOCKED_PROXY_OK.title":  "直连 TLS 握手失败（预期内：经环境变量代理出网）",
	"finding.TLS_DIRECT_BLOCKED_PROXY_OK.detail": "直连握手失败：{err}；经环境变量代理的链路已打通，证书/MITM 状态请看 TLS_VIA_PROXY_* 项",

	"finding.TLS_FAIL.title":  "TLS 握手失败",
	"finding.TLS_FAIL.action": "若 TCP 正常而 TLS 失败，多半是被中间设备 reset 或 SNI 被阻断",

	"finding.TLS_MITM.title":  "TLS 疑似被中间人拦截",
	"finding.TLS_MITM.detail": "{reason}；证书 Subject={subject} Issuer={issuer}",
	"finding.TLS_MITM.action": "确认是否安装了抓包/企业防火墙证书；AI API 的密钥会经过这台中间设备",

	"finding.TLS_OK.title":  "TLS 握手正常",
	"finding.TLS_OK.detail": "{version} {cipher} ALPN={alpn} Issuer={issuer}",

	"finding.TLS_UNVERIFIED.title":  "TLS 握手成功但证书链无法验证",
	"finding.TLS_UNVERIFIED.detail": "Subject={subject} Issuer={issuer}；{err}",

	"finding.TLS_VIA_PROXY_MITM.title":  "经环境变量代理 TLS 疑似被中间人拦截",
	"finding.TLS_VIA_PROXY_MITM.detail": "{reason}；证书 Subject={subject} Issuer={issuer}",
	"finding.TLS_VIA_PROXY_MITM.action": "确认是否安装了抓包/企业防火墙证书；AI API 的密钥会经过这台中间设备",

	"finding.TLS_VIA_PROXY_OK.title":  "经环境变量代理 TLS 握手正常",
	"finding.TLS_VIA_PROXY_OK.detail": "{version} {cipher} ALPN={alpn} Issuer={issuer}",

	"finding.TLS_VIA_PROXY_UNVERIFIED.title":  "经环境变量代理 TLS 握手成功但证书链无法验证",
	"finding.TLS_VIA_PROXY_UNVERIFIED.detail": "Subject={subject} Issuer={issuer}；{err}",

	// http
	"finding.HTTP_SKIPPED.title": "跳过 HTTP 探测（{label}）",

	"finding.HTTP_DIRECT_BLOCKED_PROXY_OK.title":  "直连 HTTP 失败（{label}，预期内：经环境变量代理出网）",
	"finding.HTTP_DIRECT_BLOCKED_PROXY_OK.detail": "{err}；经环境变量代理的请求已经成功，直连失败属于代理出网环境的正常形态",

	"finding.HTTP_FAIL.title": "HTTP 请求失败（{label}）",

	"finding.HTTP_AUTH_REQUIRED.title":  "HTTP 可达（{label}，需要鉴权）",
	"finding.HTTP_AUTH_REQUIRED.detail": "{label} {status} {statustext}，proto={proto} server={server} —— 链路在应用层是通的，缺的是 API Key 而不是网络",

	"finding.HTTP_5XX.title":  "服务端 5xx（{label}）",
	"finding.HTTP_5XX.detail": "{label} {status} {statustext} server={server}",

	"finding.HTTP_4XX.title":  "HTTP {status}（{label}）",
	"finding.HTTP_4XX.detail": "{label} {status} {statustext} proto={proto}",

	"finding.HTTP_OK.title":  "HTTP 正常（{label}）",
	"finding.HTTP_OK.detail": "{label} {status} {statustext} proto={proto} server={server}",

	// streams
	"finding.WS_OK.title":  "WebSocket 升级成功",
	"finding.WS_OK.detail": "path={path} 101 Switching Protocols，Sec-WebSocket-Accept 校验通过；{note}",

	"finding.WS_NOT_OFFERED.title":  "该路径不提供 WebSocket",
	"finding.WS_NOT_OFFERED.detail": "path={path} 返回 HTTP {status}（{note}）。链路本身已打通；如需验证 WS 请用 --ws-path 指定真实端点",

	"finding.WS_FAIL.title":  "WebSocket 升级失败",
	"finding.WS_FAIL.detail": "path={path} status={status} {note} {err}",
	"finding.WS_FAIL.action": "IDE Agent / MCP 长连接断流时优先查这一层",

	"finding.SSE_OK.title":  "SSE 流可用",
	"finding.SSE_OK.detail": "path={path} 收到 {events} 个事件，首事件 {first}ms，流在 {alive}ms 时仍打开",

	"finding.SSE_NOT_OFFERED.title":  "该路径不提供 SSE",
	"finding.SSE_NOT_OFFERED.detail": "path={path} 返回 HTTP {status}（{note}）。链路本身已打通；如需验证流式请用 --sse-path 指定真实端点",

	"finding.SSE_FAIL.title":  "SSE 流探测失败",
	"finding.SSE_FAIL.detail": "path={path} status={status} content-type={contenttype} {note} {err}",
	"finding.SSE_FAIL.action": "流式响应被截断/首字节延迟过高时，检查代理是否缓冲了响应体",

	// process
	"finding.PROC_INSPECT_FAILED.title":  "无法读取进程套接字",
	"finding.PROC_INSPECT_FAILED.action": "目标进程是 root 启动的，用 sudo 重跑可以拿到完整视图",

	"finding.PROC_NO_SOCKETS.title":  "进程当前没有网络连接",
	"finding.PROC_NO_SOCKETS.detail": "pid {pids} 没有打开任何 TCP/UDP 套接字",

	"finding.PROC_TRAFFIC_FAKEIP.title":     "该进程有出站连接落在 fake-IP 上",
	"finding.PROC_TRAFFIC_FAKEIP.title.all": "该进程的出站连接全部落在 fake-IP 上",
	"finding.PROC_TRAFFIC_FAKEIP.detail":    "{fake}/{total} 条连接的对端是 fake-IP 地址，说明流量被 TUN 接管；一旦代理规则不覆盖该端口，连接就会静默挂死",
	"finding.PROC_TRAFFIC_FAKEIP.action":    "在代理客户端里为该进程/端口配置 DIRECT 或专用规则",

	"finding.PROC_TRAFFIC_TAILSCALE.title":  "该进程有 Tailscale/overlay 连接",
	"finding.PROC_TRAFFIC_TAILSCALE.detail": "{n} 条连接的对端在 100.64.0.0/10 段",

	"finding.PROC_SPLIT_PATH.title":  "同一进程同时走真实 IP 和 fake-IP",
	"finding.PROC_SPLIT_PATH.detail": "真实公网 {pub} 条、fake-IP {fake} 条。分流规则不一致时，调试会出现「一半请求正常、一半超时」的诡异现象",

	// ------------------------------------------------------------ kernel trace
	MsgFlagEBPF:       "同时在内核中观测 TCP 探针（仅 Linux，需单独安装辅助程序 netpath-doctor-ebpf）。会临时加载只用于观测的 eBPF 程序",
	MsgFlagEBPFHelper: "辅助程序 netpath-doctor-ebpf 的路径（默认：与本程序同目录）",
	MsgFlagWatch:      "与 --ebpf 和 --pid / --proc 同用：观察新建 TCP 连接的时长，例如 10s（最长 60s）",

	MsgErrWatchUsage:      "--watch 需要同时使用 --ebpf 以及 --pid 或 --proc",
	MsgErrWatchRange:      "--watch 必须大于 0 且不超过 {max}",
	MsgErrEBPFNeedsWatch:  "--ebpf 与 --pid / --proc 同用时需要指定观察时长，例如 --watch 10s",
	MsgErrHelperNeedsEBPF: "没有 --ebpf 时 --ebpf-helper 不起作用",

	MsgSectionKtrace:      "内核观测（eBPF）",
	MsgKtraceOff:          "不可用：{reason}",
	MsgKtracePartial:      "不完整：{reason}",
	MsgKtraceLost:         "丢失了 {n} 个事件，所有“没看到”类结论已停用",
	MsgKtraceUnparsed:     "有 {n} 个 TCP 数据包无法解析，所有“没看到”类结论已停用",
	MsgKtraceWatch:        "{ms}ms 内新建 {n} 条 TCP 连接",
	MsgKtraceNoFlows:      "观测期间没有新建 TCP 连接",
	MsgKtraceNoFlowsMaybe: "没有记录到 TCP 连接，但本次观测不完整",
	MsgKtraceLimits:       "只含主动发起的 TCP 连接，不含 QUIC；更早建立的连接见上方套接字列表；之后启动的进程不在观测范围内",
	MsgKtraceMore:         "另有 {n} 条，见 --json",
	MsgKtraceSYN:          "SYN ×{n} 经 {iface}",
	MsgKtraceNoSYN:        "SYN 没有到达任何网卡",
	MsgKtraceReply:        "回包来自 {iface}",
	MsgKtraceRST:          "RST 来自 {iface}",
	MsgKtraceRetrans:      "重传 {n} 次",
	MsgKtraceDrop:         "本机丢弃 ×{n}：{reason}",
	MsgKtraceOtherNetNS:   "其他网络命名空间",
	MsgKtraceAmbiguous:    "有两条连接声明了相同地址：回包不再归因",
	MsgKtraceNoIface:      "（无网卡信息）",
	MsgKtraceIfaceIndex:   "网卡 #{n}",
	MsgKtraceTUNEvidence:  "；内核证据一致：SYN 与 SYN-ACK 都经过 {iface}",

	"ktrace.outcome.established": "保持打开",
	"ktrace.outcome.closed":      "已关闭",
	"ktrace.outcome.reset":       "被重置",
	"ktrace.outcome.refused":     "被拒绝",
	"ktrace.outcome.timeout":     "超时",
	"ktrace.outcome.unreachable": "不可达",
	"ktrace.outcome.aborted":     "提前放弃",
	"ktrace.outcome.failed":      "失败",
	"ktrace.outcome.connecting":  "仍在连接",
	"ktrace.outcome.unknown":     "未知",

	"ktrace.reason.not_linux":          "eBPF 只能在 Linux 上使用",
	"ktrace.reason.helper_not_found":   "没有找到辅助程序 netpath-doctor-ebpf",
	"ktrace.reason.helper_untrusted":   "辅助程序可能被 root 以外的用户改动过",
	"ktrace.reason.version_mismatch":   "辅助程序与 netpath-doctor 版本不一致",
	"ktrace.reason.no_permission":      "权限不足",
	"ktrace.reason.no_btf":             "内核没有类型信息（BTF）",
	"ktrace.reason.kernel_unsupported": "内核缺少所需的能力",
	"ktrace.reason.lockdown":           "内核 lockdown 禁止 eBPF 读取内核内存",
	"ktrace.reason.pid_namespace":      "正在容器内运行（不在初始 PID 命名空间）",
	"ktrace.reason.process_not_found":  "进程不存在",
	"ktrace.reason.load_failed":        "程序加载失败",
	"ktrace.reason.timeout":            "辅助程序没有及时响应",
	"ktrace.reason.helper_exited":      "辅助程序提前退出",

	"ktrace.hint.not_linux":          "在该平台上去掉 --ebpf 即可，其余结果是完整的",
	"ktrace.hint.helper_not_found":   "从同一个 Release 安装 netpath-doctor-ebpf，放在 netpath-doctor 旁边，或用 --ebpf-helper 指定路径",
	"ktrace.hint.helper_untrusted":   "以 root 运行时，只启动属主为 root、他人不可写、且所在目录只有 root 能改动的辅助程序，例如放在 /opt/netpath-doctor",
	"ktrace.hint.version_mismatch":   "请从同一个 Release 安装这两个程序",
	"ktrace.hint.no_permission":      "给辅助程序授予所需权能：sudo setcap cap_bpf,cap_perfmon+ep <netpath-doctor-ebpf 的路径>（撤销：sudo setcap -r <路径>）；非 root 运行时只能观测你自己用户的进程",
	"ktrace.hint.no_btf":             "需要以 CONFIG_DEBUG_INFO_BTF 编译的内核",
	"ktrace.hint.kernel_unsupported": "支持 Linux 6.1 及以上；更低版本可能只有部分能力可用",
	"ktrace.hint.lockdown":           "lockdown=confidentiality 下无法使用 --ebpf；lockdown=integrity 可以",
	"ktrace.hint.pid_namespace":      "请改在宿主机上运行",
	"ktrace.hint.process_not_found":  "请检查 pid 或进程名",
	"ktrace.hint.load_failed":        "其余结果不受影响；欢迎附上内核版本反馈此问题",
	"ktrace.hint.timeout":            "其余结果不受影响；可在机器空闲时重试",
	"ktrace.hint.helper_exited":      "其余结果不受影响；若反复出现请反馈",

	MsgDropHintFirewall: "查找丢弃它的规则：sudo nft list ruleset，或 sudo iptables-save",
	MsgDropHintRPFilter: "回包进来的网卡不是内核回访该地址会用的网卡：多个 VPN 共存时请检查策略路由与 sysctl net.ipv4.conf.*.rp_filter",
	MsgDropHintTC:       "被流量控制过滤器丢弃：tc filter show dev <网卡> egress（或 ingress）",
	MsgDropHintCgroup:   "被挂在 cgroup 上的 eBPF 程序丢弃，常见于容器或安全软件：sudo bpftool cgroup tree",
	MsgDropHintQdisc:    "被网卡发送队列丢弃：tc -s qdisc show",
	MsgDropHintNeigh:    "下一跳没有应答 ARP / NDP：检查 ip neigh，以及网关是否在这个网络里",
	MsgDropHintRoute:    "路由已不存在：检查 ip route 与 ip rule",
	MsgDropHintMTU:      "数据包超过链路允许的大小：对比各网卡 MTU，隧道需要更小的值",

	"finding.KTRACE_LOCAL_DROP.title":          "数据包被本机丢弃",
	"finding.KTRACE_LOCAL_DROP.detail":         "{mode} 探针到 {remote}：内核在本机丢弃了 {n} 个发出的数据包，原因 {reason}，网卡 {iface}",
	"finding.KTRACE_LOCAL_DROP.detail.ingress": "{mode} 探针到 {remote}：回包已到达 {iface}，但内核在本机丢弃了 {n} 个数据包，原因 {reason}",

	"finding.KTRACE_SYN_NO_REPLY.title":  "SYN 已交给网卡，但没有收到任何回应",
	"finding.KTRACE_SYN_NO_REPLY.detail": "{mode} 探针到 {remote}：已把 {syn} 个 SYN 交给 {egress}；观测点既没有记录到回包，也没有记录到本机丢包，问题在这张网卡之后，或在这些观测点覆盖不到的路径上",
	"finding.KTRACE_SYN_NO_REPLY.action": "在观测点内丢包的本机规则不是原因；请检查 {egress} 之后的环节：TUN 背后的程序、网关或远端防火墙",

	"finding.KTRACE_RST_RECEIVED.title":  "连接被 RST 拒绝",
	"finding.KTRACE_RST_RECEIVED.detail": "{mode} 探针到 {remote}：RST 从 {reply} 进来",
	"finding.KTRACE_RST_RECEIVED.action": "若来自 lo，是本机没有程序监听该端口；若来自 TUN，是其背后的程序拒绝了连接；若来自物理网卡，是远端主机或途中的防火墙",

	"finding.KTRACE_TUN_HANDLED.title":  "这条连接由 TUN 背后的程序处理",
	"finding.KTRACE_TUN_HANDLED.detail": "{mode} 探针到 {remote}：SYN 与 SYN-ACK 都经过 {egress}。代理客户端与普通 VPN 在这里看起来是一样的",
	"finding.KTRACE_TUN_HANDLED.action": "握手成功不代表远端可达，请以应用层首包 / TLS / HTTP 的结果为准",

	"finding.KTRACE_ROUTE_MISMATCH.title":  "连接没有走预测的路由",
	"finding.KTRACE_ROUTE_MISMATCH.detail": "{mode} 探针到 {remote}：ip route get 预测走 {predicted}，SYN 实际从 {egress} 发出",
	"finding.KTRACE_ROUTE_MISMATCH.action": "对照 ip rule 与防火墙标记：按标记、用户或 cgroup 生效的规则不在预测范围内",

	"finding.KTRACE_DST_REWRITTEN.title":  "连接目标在本机被改写",
	"finding.KTRACE_DST_REWRITTEN.detail": "{mode} 探针：拨号目标是 {requested}，连接实际去往 {actual}，经 {egress}",
	"finding.KTRACE_DST_REWRITTEN.action": "有透明代理在工作（NAT 重定向或 eBPF connect 钩子），请确认这是有意的",

	"finding.KTRACE_UNAVAILABLE.title":  "没有内核观测数据，其余检查照常完成",
	"finding.KTRACE_UNAVAILABLE.detail": "{reason}（{err}）",

	"finding.PROC_CONN_FAILURES.title":  "观察期间该进程有连接失败",
	"finding.PROC_CONN_FAILURES.detail": "{total} 条新连接中有 {failed} 条未能建立：{list}",
	"finding.PROC_CONN_FAILURES.action": "对其中一个地址运行 netpath-doctor --ebpf <地址:端口>，看它停在哪一步",
}
