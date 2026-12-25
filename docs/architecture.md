English | [简体中文](architecture.zh-CN.md)

# NetPath-Doctor Architecture

> Network path diagnosis for AI toolchains on a machine with several network
> agents at once (single static Go binary)
> Version: v0.1 (MVP) · Platforms: macOS first, Linux routing baseline

---

## 1. The problem

On a machine that runs Clash/Mihomo (fake-IP TUN), Tailscale, Shadowrocket and a
corporate VPN at the same time, "the AI toolchain cannot connect" is almost
never a plain DNS problem. Typical symptoms:

| Symptom | What is actually happening |
| --- | --- |
| `git push` over SSH hangs while HTTPS to the same host works | A fake-IP TUN took over `:22`; the proxy answered the TCP handshake and forwarded nothing |
| Half the requests of a process succeed, half time out | Inconsistent split rules: some connections take the real IP, some the fake IP |
| The API key returns 401/403 | The path is fine; what is missing is authentication |
| An IDE agent / MCP long connection drops mid-stream | The proxy buffers the stream, or a middlebox rewrote the WebSocket upgrade |
| A local service (MCP server) is unreachable | `NO_PROXY` does not cover `localhost`, so the request went into the proxy |
| TLS fails intermittently | A corporate firewall or a capture tool replaced the certificate (MITM) |

The goal of NetPath-Doctor: **draw the whole chain — process → environment
proxy → DNS → route → interface → TCP → application banner → TLS → HTTP/1.1 &
HTTP/2 → WebSocket / SSE — and name the layer where it was hijacked,
conflicted, or swallowed.**

### Non-goals

- Never modify any system network or proxy setting (all collection and probing
  is read-only; the optional `--ebpf` only adds observation, see §7)
- No permanent monitoring, no host-wide traffic statistics
- No Windows collection (the application-layer probes still work)
- No automatic repair — only actionable conclusions

---

## 2. Layering

```
                         ┌──────────────────────────────┐
                         │   cmd/netpath-doctor (main)  │
                         └──────────────┬───────────────┘
                                        │
                         ┌──────────────▼───────────────┐
                         │  internal/cli                │
                         │  flags · target · orchestration
                         └───┬────────┬────────┬────────┘
                             │        │        │
        ┌────────────────────▼──┐  ┌──▼────────┐  ┌▼──────────────────┐
        │ internal/platform     │  │ internal/ │  │ internal/render   │
        │ (build-tag isolated   │  │ probe     │  │ terminal topology │
        │  OS collectors)       │  │ layered   │  │ / JSON            │
        └────────┬──────────────┘  │ probes    │  └────────▲──────────┘
                 │                 └─────┬─────┘           │
        ┌────────▼───────────────────────▼────────┐  ┌─────┴────────────┐
        │ internal/parse/{netparse,darwinparse,    │  │ internal/diagnose│
        │                    linuxparse}           │  │ pure rule engine │
        │ pure parsers (no build tag, unit-testable│  └──────────────────┘
        │ on any platform)                         │
        └──────────────────────────────────────────┘
                                │
                         ┌──────▼───────┐
                         │ internal/model│
                         │ platform-free │
                         │ data structs  │
                         └──────────────┘
```

Key constraints:

- **`internal/parse/*` carries no build tag** and is made of pure functions
  (string in → struct out). `go test ./...` on macOS therefore covers the Linux
  `ip route` / `ip rule` / `resolvectl` parsers too.
- **`internal/platform` is the only build-tagged collection layer**; it only
  runs commands and calls parsers.
- **`internal/probe`, `internal/diagnose` and `internal/render` are completely
  platform independent.**
- **`internal/redact` redacts the `Report` right before rendering** (see §10)
  and `internal/i18n` provides the zero-dependency bilingual catalogue (see
  §4.1); neither pulls in a third-party package nor touches the network.
- **Zero third-party dependencies** (standard library only), which keeps
  `GOOS=linux go build ./...` clean on any machine.

---

## 3. Layout

```
cmd/netpath-doctor/         main; nothing but os.Exit(cli.Run(...))
internal/
  model/report.go           Report / Finding / Target / DNSResult / ... every struct
  cli/cli.go                flag parsing, target normalisation, orchestration, process mode
  platform/
    platform.go             Collector interface
    exec.go                 read-only command runner with timeouts
    collector_darwin.go     //go:build darwin
    collector_linux.go      //go:build linux
    collector_other.go      //go:build !darwin && !linux
    ebpf.go                 client of the optional eBPF helper: find, check, start, read, stop (§7)
    cookie_linux.go         //go:build linux   SO_COOKIE, ties a probe socket to its kernel events
    tunholder.go            TUNHolder: kernel evidence that a process owns a TUN device
    tunholder_linux.go      //go:build linux   /proc/<pid>/fdinfo scan
  ktrace/                   helper protocol and event → connection logic, standard library only (§7)
  parse/
    netparse/               IP classification (fake-ip/CGNAT/…), proxy env, ps, lsof, route semantics
    darwinparse/            scutil --dns / scutil --proxy / route -n get / ifconfig / netstat -rn / dscacheutil
    linuxparse/             ip route get (JSON + text) / ip rule / resolv.conf / resolvectl / sysfs / ss / /proc fdinfo
  probe/
    dnsmsg.go               hand-rolled DNS message codec (avoids a third-party dependency)
    dns.go                  system / raw UDP / DoH three-way resolution + hijack detection
    tcp.go                  TCP handshake, HTTP CONNECT / SOCKS5 proxy dialling, banner, WebSocket, SSE
    tcpinfo_linux.go        //go:build linux   TCP_INFO (RTT + retransmissions) read before close
    tcpinfo_other.go        //go:build !linux  no-op, so the fields are omitted rather than faked
    http.go                 TLS handshake + MITM detection, HTTP/1.1 & HTTP/2
  redact/redact.go          two-layer redaction: always-on credential scrubbing + --redact pseudonymisation (§10)
  i18n/                     zero-dependency en/zh catalogue, --lang / NETPATH_LANG / LANG resolution (§4.1)
  diagnose/rules.go         pure rule engine (Report → Findings + Verdict)
  render/                   terminal topology + JSON
ebpf/                       a Go module of its own: the optional helper netpath-doctor-ebpf (§7)
  bpf/                      eBPF programs, the committed object and a harness that runs them against a fake kernel (stub/), MIT OR GPL-2.0-only
  cmd/netpath-doctor-ebpf/  argument checks and the event stream
  internal/tracer/          load, attach, decode, classify failures
  integration/  bench/  testkernel/
docs/
  ebpf.md                   user guide of the kernel trace (also in Simplified Chinese)
  architecture.md           this file
  architecture.zh-CN.md     the same document in Simplified Chinese
  assets/                   terminal demo SVG and VHS recording script
```

---

## 4. CLI design

```
netpath-doctor [flags] <domain | host:port | url>
netpath-doctor --pid <pid>
netpath-doctor --proc <name>
netpath-doctor --ebpf --pid <pid> --watch <duration>
```

| Flag | Meaning |
| --- | --- |
| `--json` | machine-readable output (includes the `attribution` block) |
| `--no-color` | disable ANSI colour (on by default on a TTY) |
| `--port <n>` | target port; a port in `host:port` or the URL wins |
| `--path <p>` | path used by the HTTP / WS / SSE probes |
| `--timeout <d>` | per-layer timeout, default 8s |
| `--ws` / `--ws-path` | WebSocket upgrade probe |
| `--sse` / `--sse-path` / `--sse-hold` | SSE stream keep-alive probe |
| `--no-doh` / `--doh <url>` | disable / override the DoH reference resolver |
| `--no-udp` | skip the raw UDP queries to the upstream nameservers |
| `--no-http` / `--no-tls` / `--tls` | manual control over the application-layer probe range |
| `--insecure` | skip certificate verification while probing (certificate facts are still reported) |
| `--fakeip-range <cidr>` | register an extra fake-IP block (comma separated) |
| `--max-ips <n>` | how many resolved addresses to trace, default 2 |
| `--pid` / `--proc` | process mode: list and classify every socket of a process |
| `--ebpf` / `--ebpf-helper <path>` | also observe the TCP probes in the kernel, Linux only (§7) |
| `--watch <d>` | with `--ebpf` and `--pid` / `--proc`: follow new connections, at most 60s (§7) |
| `--redact` / `--share` | share-safe output: pseudonymise addresses, usernames, home directories, MACs and private host names (§10) |
| `--lang en\|zh` | output language; defaults to `NETPATH_LANG` → `LANG`/`LC_ALL` → English (§4.1) |
| `--version` | print the version |

### Target normalisation

| Input | Host | Port | Scheme |
| --- | --- | --- | --- |
| `api.anthropic.com` | api.anthropic.com | 443 | https |
| `github.com:22` | github.com | 22 | tcp |
| `https://api.openai.com/v1` | api.openai.com | 443 | https |
| `http://example.com` | example.com | 80 | http |
| `198.18.0.152` | 198.18.0.152 | 443 | https (IsIP=true, DNS skipped) |
| `[2001:db8::1]:443` | 2001:db8::1 | 443 | https |

Whether a port speaks TLS is inferred from
`tlsPorts = {443, 8443, 9443, 4443, 4433, 853, 993, 995, 465}` and can be
overridden with `--tls` / `--no-tls`.

### 4.1 Language selection (`internal/i18n`)

`internal/i18n` is a standard-library-only catalogue (`en` / `zh`): no
third-party i18n framework, no magic beyond a map lookup. The language is
resolved with the following precedence — **the first recognisable value wins**:

1. `--lang en|zh` (explicit, highest priority)
2. `NETPATH_LANG` (`en` / `zh`; regional spellings such as `zh-CN` and `en_US`
   are accepted)
3. the system `LC_ALL`, then `LANG`
4. fallback: English

Any unrecognised value falls back to English — never an error, never
half-translated output. In `--json` every field name and every `code` is a
language-independent ASCII identifier; only `title` / `detail` / `action`
follow the language, so a downstream agent can program against `code` instead
of parsing prose.

---

## 5. Platform abstraction (`internal/platform`)

```go
type Collector interface {
    Name() string
    DNSConfig(ctx) (*model.DNSConfig, error)
    SystemProxy(ctx) (*model.SystemProxy, error)
    RouteTo(ctx, ip net.IP) (*model.Route, error)
    Interfaces(ctx) ([]model.Interface, error)
    Interface(ctx, name string) (*model.Interface, error)
    RouteTable(ctx) ([]RouteTableEntry, error)
    Agents(ctx) ([]model.Agent, error)
    Listeners(ctx) ([]model.Listener, error)
    ProcessSockets(ctx, pid int) ([]model.Socket, error)
    PIDsByName(ctx, name string) ([]int, error)
    SystemResolve(ctx, host string) ([]string, error)
    NetworkServices(ctx) []string
}
```

### 5.1 macOS (`collector_darwin.go`)

| Capability | Command | Parser | Notes |
| --- | --- | --- | --- |
| DNS chain | `scutil --dns` | `darwinparse.ParseScutilDNS` | separates the global resolver from the `for scoped queries` sections; parses `if_index : 12 (en0)` |
| System proxy | `scutil --proxy` | `darwinparse.ParseScutilProxy` | |
| Route hit | `route -n get <ip>` | `darwinparse.ParseRouteGet` | `gateway` may be absent (on-link); MTU comes from the trailing statistics line |
| Routing table | `netstat -rn -f inet` | `darwinparse.ParseNetstatRoutes` | BSD classful shorthand: `1` = `1.0.0.0/8` |
| Interfaces | `ifconfig [-a\|<iface>]` | `darwinparse.ParseIfconfig` | hex netmask → prefix; strips the `%utun8` scope |
| System resolve | `dscacheutil -q host -a name <h>` | `darwinparse.ParseDscacheutilHost` | goes through mDNSResponder, exactly like an ordinary app; falls back to `net.LookupIP` |
| Process scan | `ps -Ao pid,ppid,user,comm,args` | `netparse.ParsePS` | recognises mihomo/clash/surge/sing-box/tailscale/wireguard/openvpn/anyconnect/shadowrocket/xray/v2ray/zerotier/warp and capture tools |
| Listening ports | `lsof -nP -iTCP -sTCP:LISTEN` | `netparse.ParseLsofListeners` | |
| Process sockets | `lsof -Pan -p <pid> -i` | `netparse.ParseLsofSockets` | **must be filtered by PID a second time**: run as a non-root user against a root PID, macOS silently falls back to "print every visible socket"; the tool detects that case and reports an error instead of a wrong answer |
| Network services | `networksetup -listallnetworkservices` | `darwinparse.ParseNetworkServices` | sees VPNs that leave no process trace (`Tailscale`, `Shadowrocket`) |

**utun ownership inference** (macOS exposes no reliable owner field, so several
signals are fused):

1. interface address inside `198.18.0.0/15` or `240.0.0.0/4` → `tun-fakeip`
2. interface address inside `100.64.0.0/10` or containing `fd7a:115c:a1e0::/48` → `tailscale`
3. cross-checked against the `ps` process list and the `networksetup` service names
4. with several candidates, prefer the core process (command line containing
   `-f <config>` or a path containing `cores/`)
5. emit `confidence`: single candidate → `high`; several → `medium`; none → `low`

### 5.2 Linux (`collector_linux.go`)

| Capability | Source | Parser |
| --- | --- | --- |
| DNS chain | `resolvectl status` (preferred) → `/etc/resolv.conf` | `linuxparse.ParseResolvectl` / `ParseResolvConf` |
| Route hit | `ip -j route get <ip>` (text form as fallback) | `linuxparse.ParseIPRouteGet` |
| Policy routing | `ip rule list` | `linuxparse.ParseIPRule` + `NonDefaultRules` |
| Routing table | `ip route show table all` | normalised directly |
| Interfaces | `/sys/class/net/<name>/{operstate,type,mtu,address,wireguard}` + `net.Interface` | `linuxparse.ClassifySysfsIface` |
| Process sockets | `ss -tunp` (fallback: `/proc/<pid>/fd` + inode matching against `/proc/net/{tcp,tcp6,udp,udp6}`) | `linuxparse.ParseSS` |
| Process scan | `ps -Ao pid,ppid,user,comm,args` | `netparse.ParsePS` |
| TUN ownership | `/proc/<pid>/fdinfo/<fd>` of descriptors linked to `/dev/net/tun`, matched on the `iff:` line | `linuxparse.ParseFdinfoIff` |

Interface kinds: `tun` / `tap` / `tailscale0` / `wg0` (including a `wireguard`
sysfs directory) / `veth` / `docker0` / `cni0` / `virbr*` / `zt*` / physical.
The hex addresses in `/proc/net/*` are decoded as little-endian words.

**TUN ownership is a fact, not a guess, when the kernel can be asked.**
`linuxCollector.TUNHolders` scans `/proc/<pid>/fd`, keeps the descriptors whose
link target is a TUN character device, reads their `fdinfo` and returns every
process whose `iff:` line names the egress interface. `cli.pickTUNHolder` hands
the result to `diagnose.AttributeInterfaceWithHolder`, which reports the holding
process with `confidence: high`, `evidence: proc-fdinfo` and a basis that quotes
the file it read. The scan is read-only, sorted by PID, bounded by a timeout and
never fails: a process whose descriptors belong to another user (or that a
container hides) is simply not reported, and the report then falls back to the
heuristic of §5.1 with `evidence: heuristic` — identical to v0.1.1.

`ip rule` output is written into `Report.IPRules` (`model.IPRule`) by
`cli.collectIPRules`, and the rule engine turns it into `POLICY_ROUTING` (see
§8). The three rules every Linux host ships with (`local` / `main` / `default`
at priorities 0 / 32766 / 32767) are treated as background noise by
`stockIPRule`; only the remaining entries are explained — Tailscale uses its own
table (52), Clash/mihomo redirects with an fwmark → TUN table. Policy routing
is one of the strongest signals for "which client stole the traffic".

### 5.3 Other platforms (`collector_other.go`)

Returns an `unsupported` collector: every OS query fails with a clear error,
while the DNS / TCP / TLS / HTTP / WS / SSE probes in `internal/probe` keep
working, so the user still gets an application-layer verdict.

---

## 6. Layered probes (`internal/probe`)

### 6.1 Three-way DNS

| Path | Implementation | Purpose |
| --- | --- | --- |
| `system` | platform `SystemResolve` | "what an ordinary application sees" |
| `udp:<ns>` | own DNS message codec + raw UDP:53 | tells whether the hijack is in the resolver configuration or on the network path (a fake-IP TUN transparently intercepts UDP 53) |
| `doh:<name>` | RFC 8484, `net/http` + a pinned dial address | **trusted reference**: TLS-validated, so a fake-IP TUN cannot forge it (unless a MITM CA is installed) |

The DoH transport pins `DialContext` to a literal IP (`1.1.1.1` / `8.8.8.8` /
`9.9.9.9`) and validates the certificate against `ServerName` — otherwise
resolving the DoH hostname under fake-IP would itself return a fake address and
the reference answer would be worthless.

**Hijack detection** (`detectHijack`):

- the system answer falls in a fake-IP block → `DNS_FAKEIP`
- the system answer is fake-IP while the DoH reference is a public address → `DNS_HIJACKED` (critical)
- every upstream nameserver answers fake-IP over raw UDP → `DNS_UDP_INTERCEPTED` (the hijack happens at the network layer)
- system and DoH are both public but differ → informational only (CDN
  geo-steering), not a hijack

**Fake-IP blocks** (`netparse.builtinFakeIPRanges`): IPv4 `198.18.0.0/15`,
`198.18.0.0/16`, `240.0.0.0/4`, `192.0.0.0/24`; IPv6 `fc00::/18` (mihomo
default) and `fdfe:dcba:9876::/96` (sing-box default). Without the two IPv6
entries a dual-stack TUN answer looks like a real public IPv6 address and every
fake-IP rule silently misfires. `--fakeip-range` registers extra blocks at
runtime (`netparse.AddFakeIPRange`).

**Dual-stack split** (`DNS_DUALSTACK_SPLIT`): when the A record is fake-IP and
the AAAA record is a real public address, IPv6-preferring clients bypass the
proxy TUN entirely and connect directly — which shows up as timeouts, blocked
connections or an unexpected egress IP. This check is deliberately separate
from the hijack check, because when both hold the remediation differs.

### 6.2 TCP

- Direct: `net.Dialer` + timeout, recording duration, local address and remote
  address
- Via proxy: hand-rolled **HTTP CONNECT** (including
  `Proxy-Authorization: Basic`; a `407` is reported explicitly as "credentials
  required") and **SOCKS5** (the greeting offers both "no authentication" and
  RFC 1929 username/password and follows the server's choice), which is what
  makes "direct vs environment proxy" two genuinely comparable real paths
- `LocalAgent`: the peer is a fake-IP → explicitly flagged as "the SYN was
  answered by the local TUN/proxy, the real remote is unverified"
- **Kernel numbers (Linux)**: just before the socket is closed, `tcpinfo_linux.go`
  reads `TCP_INFO` with `getsockopt` and records `rtt_ms` (from `tcpi_rtt`,
  microseconds) and `retransmits` (from `tcpi_total_retrans`). The struct is
  parsed by byte offset — 68 and 100 — instead of through a Go struct, so no
  compiler padding can move a field on amd64 or arm64; both offsets sit in the
  prefix of `struct tcp_info` that has never changed. `rtt_scope` says what the
  numbers were measured against: `target` for a direct dial, `proxy` for the hop
  to the environment proxy, so a proxied probe is never read as the RTT to the
  target. Everything is omitted — never zeroed — when the platform cannot answer
  (macOS has no standard-library call for it) or when the kernel has no RTT
  sample yet; a measured 0 retransmissions is a real value and is kept.

### 6.3 Application banner

For server-speaks-first ports — `{21,22,23,25,110,143,465,587,993,995,3306,
5432,6379,27017}` — the first packet is read after the handshake. **Handshake
succeeded but no application data at all = `L7_SWALLOWED`**, which is exactly
how `github.com:22` swallowed by a fake-IP TUN is detected.

### 6.4 TLS

- `tls.Client` with ALPN `["h2","http/1.1"]`
- records version, cipher suite, ALPN, chain length, subject, issuer, NotAfter
- manual `x509.Verify` (`InsecureSkipVerify` + an explicit Verify) so the
  **exact failure reason** can be reported
- **MITM detection**: issuer/subject matching `mitmproxy` / `Charles` /
  `Fiddler` / `Proxyman` / `Zscaler` / `Netskope` / `Palo Alto` / `Fortinet` /
  `Sophos` / `Sangfor` / `QiAnXin` …, or a self-signed certificate, or
  `UnknownAuthorityError`

### 6.5 HTTP/1.1 & HTTP/2

- `h1-direct` (forced `NextProtos=["http/1.1"]`)
- `h2-direct` (`ForceAttemptHTTP2`), using `resp.Proto` to confirm h2 was really
  negotiated
- `h1-envproxy` (only when an environment proxy exists), to compare direct and
  proxied behaviour
- 401/403 are classified as **path fine, credentials missing**
  (`HTTP_AUTH_REQUIRED`, severity=ok), so an auth problem is never reported as
  a network problem

### 6.6 WebSocket upgrade

Hand-rolled RFC 6455 handshake (avoids `gorilla/websocket`):

- sends `Upgrade` / `Connection` / `Sec-WebSocket-Key` /
  `Sec-WebSocket-Version: 13`
- validates `101` and `Sec-WebSocket-Accept == base64(sha1(key + GUID))`
- tries to read one frame within 1.5s after the upgrade
- **ALPN advertises `http/1.1` only**: the RFC 6455 upgrade runs over HTTP/1.1,
  and advertising h2 makes the server answer with HTTP/2 while we send an
  HTTP/1.1 request (this defect was caught and fixed by the `TestProbeWS` unit
  test)

A non-101 response with status 401/403/404/426 → `WS_NOT_OFFERED` (the path is
up, that route simply has no WebSocket).

### 6.7 SSE keep-alive

A GET with `Accept: text/event-stream`, checking:

- status code and `Content-Type`
- how many `data:` / `event:` lines arrive inside the `--sse-hold` window
  (2s by default)
- first-event latency and whether the stream stays open

4xx → `SSE_NOT_OFFERED` (the path is up); 200 but not an event stream, or no
events at all → `SSE_FAIL`. This is how "the IDE agent / MCP long connection is
buffered or truncated by a proxy" is located.

### 6.8 Two orchestration decisions (`internal/cli`)

**A proxy port must be proven alive.** A non-root `lsof` cannot see a
root-owned listener (Surge and Clash Verge's Service Mode both look like this),
so "lsof shows no listener" must never on its own mean "the proxy is dead".
`probeProxyReachability` opens a real TCP connection to every configured
environment proxy endpoint with a fixed `proxyReachTimeout = 300ms` — it only
answers "is something listening on this loopback port", and a live port answers
in well under a millisecond. The result is handed to the rule engine as
`map[port]bool`:

- a visible listener exists → normal;
- no visible listener but the TCP probe succeeded → `ENV_PROXY_ROOT_LISTENER`
  (info, nothing to do);
- no visible listener and the probe failed → `ENV_PROXY_DEAD` (critical).

`--pid` / `--proc` mode runs the same probe, otherwise the very same root-owned
listener would still be reported as a dead proxy there.

**Once the direct path is dead, every later direct probe must short-circuit.**
After a failed direct TCP handshake, all remaining direct probes (banner, TLS,
HTTP/1.1, HTTP/2) would each burn a full `--timeout` (8s by default, 24s in
total) on a path already known to be dead. The orchestrator marks them with a
`SkippedReason` and skips them, and additionally:

- if the environment-proxy chain works (proxy tunnel plus a successful proxied
  TLS/HTTP probe), the direct failure yields `TCP_DIRECT_BLOCKED_PROXY_OK`
  (info) instead of `TCP_FAIL` (critical) — a proxy-only egress environment
  looks exactly like this and must not raise an alarm;
- if direct is down but the proxy is usable, TLS is retried through the proxy
  (`TLSViaProxy`) so the certificate and MITM picture is still available;
- only when neither works does it fall through to `TCP_FAIL` / `TLS_FAIL` /
  `HTTP_FAIL`.

---

## 7. Kernel trace: the optional eBPF helper

User guide, overhead and tested environments: [ebpf.md](ebpf.md).

```
netpath-doctor (your user)                 netpath-doctor-ebpf (CAP_BPF, CAP_PERFMON)
  │  start: -mode probe | watch               │
  ├──────────────────────────────────────────►│ check the environment, load, attach
  │◄── ready {features} ──────────────────────┤
  │  TCP probes / --watch window              │ kernel ──ring buffer──► events
  │◄── event … ───────────────────────────────┤
  ├── close stdin ───────────────────────────►│ detach, drain, count losses
  │◄── summary {lost} ────────────────────────┤ exit: the kernel frees everything
```

**Why a second program.** Linking `cilium/ebpf` would end the zero-dependency
rule for every user, and running the whole tool with privileges would diagnose
the wrong environment: `sudo` drops the proxy variables, and routing rules by
user stop matching. This way the probes stay unprivileged and the main module
keeps an empty `require`. The compiled object is committed, so building needs
neither clang nor kernel headers.

**Protocol** (`internal/ktrace`): one JSON object per line, versioned, imported
by both sides. The client starts the probes only after `ready`.

**Hooks**, all `tp_btf`:

| Tracepoint | Used for | Target mode | `--watch` |
| --- | --- | --- | --- |
| `inet_sock_set_state` | owner, outcome, duration, retransmits, socket error | yes | yes |
| `net_dev_start_xmit` | interface the SYN leaves through | yes | never |
| `netif_receive_skb` | interface the answer arrives on | yes | never |
| `kfree_skb` | packets this machine drops, and why | yes | never |

The last three can run for every packet, so they only exist while the TCP probes
run and are gone before TLS and HTTP start. The retransmission count and the
socket error are read when the socket closes, so no further hook is needed.

Details that are easy to get wrong:

- The owner is only known at `CLOSE → SYN_SENT`, which runs inside `connect()`;
  later state changes can happen in interrupt context. The source port is still 0
  at that moment and is 0 again at `CLOSE`.
- The kernel reuses socket memory at once. The programs number the connections
  and forget the socket when it closes; the address never leaves the kernel.
  Every later state change compares the peer of the socket with the one it had
  when it was opened, so an entry whose end was missed cannot take over another
  connection.
- Only sockets opened by the followed processes are entered in the table, and
  packets are matched against it. Traffic of others is never reported. The four
  UIDs of the process are checked again for every new connection, and a process
  that is gone, whose PID was reused or whose credentials changed is dropped.
- Two connections with the same addresses (different devices, routing domains
  or namespaces) stop being attributed. The index keeps the state "two
  connections claim this", a third one does not get the tuple back, and both
  flows are marked `ambiguous`. That state does not depend on one entry staying
  in place: the addresses are recorded in a table that is only ever written,
  and every change of an index entry is a compare-and-swap on the element
  itself. An update of a map replaces its element and a delete looks the
  current one up by key, so comparing and then deleting by key could remove
  what another CPU wrote in between; a removal therefore claims the element
  first, and only the CPU that claimed it deletes it. The marker is written
  before the owners are notified, and the receiving and dropping hooks read the
  entry again right before they report. A flow that is ambiguous yields no
  conclusion at all: neither "not seen" nor a positive one from what was
  recorded for it.
- Every entry is bound to the identity of the socket, its namespace, its owner
  and both of its addresses, and is checked in the state, sending and dropping
  hooks alike; an entry whose socket memory serves another connection is
  dropped. The process is bound to the start time of its group leader.
- The entries of the address index name their socket and are checked the same
  way before an answer or a drop is attributed: an entry of a connection that is
  gone, or whose socket is another one, is dropped and attributes nothing. A
  registration that loses to another CPU, or a full index, makes the addresses
  ambiguous like a second owner.
- The entry of a connection is removed in two steps, because a delete looks
  the current element up by key: it is claimed first, and committed before the
  delete. A connection that starts on the same socket takes a claimed entry
  over on the element itself, and nothing takes a committed one over, so an
  older removal can never delete the entry of a newer connection. A connection
  that cannot be followed counts as a lost event, and the report then concludes
  nothing from its absence.
- Should the record of the addresses claimed twice be full, an ambiguity could
  not be remembered; from then on no connection gets an address alone, and
  every new connection is marked and counted as a loss.
- Identity alone does not prove that a connection is still there: a socket that
  was closed keeps its cookie, its addresses and its owner, and its object can
  outlive the connection, because the kernel detaches it from its tables before
  it updates the state and releases it only later. Attributing a packet
  therefore also requires the socket not to be in state `CLOSE` and still to be
  attached to its file; a read that succeeds only proves that the memory is
  readable. The state hook is exempt, since it is what reports the end.
- Reads never leave the linear part of a packet (`len - data_len`); a header
  that is not there is counted as unreadable.
- Packets that cannot be read (a fragment that is not the first one, more than
  four IPv6 extension headers) are counted. While that count is above zero,
  absence proves nothing, exactly as after a lost event.
- The numbers of the drop reasons change between kernels, so names are read from
  the BTF of the running one.
- Waking the reader for every event cost up to 55% of the throughput of short
  connections in the feasibility study. The programs wake it at 64 KiB, and it
  polls every 50 ms.
- A probe socket is recognised by its `SO_COOKIE`, not by address and port, which
  a transparent proxy may change.

**Rules.** Evidence explains a probe and never overrules it.
`ktrace.CanProveAbsence` decides whether "not seen" may be used: no event lost,
no unreadable packet, a regular end, and every hook the claim depends on
attached.

| Code | Condition | Severity |
| --- | --- | --- |
| `KTRACE_LOCAL_DROP` | a packet was dropped here for a reason in `dropHints` | critical |
| `KTRACE_SYN_NO_REPLY` | SYN sent, no answer, no drop, absence provable | warn |
| `KTRACE_RST_RECEIVED` | a RST ended the handshake | warn |
| `KTRACE_TUN_HANDLED` | SYN and SYN-ACK on the same TUN; on a fake-IP it is added to `TCP_ANSWERED_LOCALLY` instead | info |
| `KTRACE_ROUTE_MISMATCH` | another interface than `ip route get` predicted | warn |
| `KTRACE_DST_REWRITTEN` | the socket or the packet has another destination than was dialled | info |
| `KTRACE_UNAVAILABLE` | the trace could not run | info |

The first three drop to info when the probe succeeded anyway or the environment
proxy works.

**Degradation.** `kernel_trace.status` is `ok`, `partial` or `unavailable`, with a
`reason_code`. No reason changes the exit code or the other results:

- not Linux, no helper, wrong version, no permission, no BTF, lockdown,
  container: `unavailable`. The helper checks these before it loads anything,
  because the errors of a failed load are misleading;
- a missing hook: `partial`, only the rules that need it are off;
- a crash or a hang: `partial`, what was seen is shown, absence proves nothing.

**Trust.** The helper may carry file capabilities, so it accepts no filter, object
or output path, compares the owner of a process with the real user, again inside
the kernel program, and refuses to print to a terminal. In the other direction,
netpath-doctor never searches `PATH`, passes no environment on, and as root only
starts a file that nobody but root can replace.

---

## 8. Rule engine (`internal/diagnose`)

Pure function: `Analyze(Input{Report, Attribution, RouteTable, ...}) →
([]Finding, verdict)`.

A `Finding` is `Severity` (critical/warn/info/ok) + `Code` + `Layer` + `Title` +
`Detail` + `Action`. Output is stably sorted by severity and ends with a
one-line `Verdict`.

| Layer | Code | Trigger |
| --- | --- | --- |
| env | `ENV_PROXY_SET` / `ENV_PROXY_NONE` | whether an environment proxy is configured |
| env | `ENV_PROXY_ROOT_LISTENER` | no visible listener but the TCP liveness probe succeeded (info, §6.8) |
| env | `ENV_PROXY_DEAD` | the proxy port has neither a visible listener nor a successful probe (critical) |
| env | `ENV_PROXY_FAKEIP` | the proxy address itself is a fake-IP (critical) |
| env | `ENV_PROXY_NO_LOCALHOST_BYPASS` | `NO_PROXY` does not cover localhost |
| env | `ENV_AND_SYSTEM_PROXY` | system proxy and environment proxy are both active |
| agents | `AGENTS_RUNNING` | list of the recognised takeover processes |
| agents | `MULTI_AGENT` | ≥2 kinds of takeover process online at once |
| route | `EGRESS_OWNER` | egress interface ownership (daemon + pid + confidence + basis) |
| route | `ROUTE_CATCHALL_TUN` | an aggregate/default route points the public address space at a tunnel |
| route | `ROUTE_GATEWAY_FAKEIP` | the next-hop gateway is inside a fake-IP block |
| route | `ROUTE_QUERY_FAILED` | the route lookup failed |
| route | `PORT_NONHTTP_ON_TUN` | a non-HTTP port is going through a fake-IP TUN (**proactive warning**) |
| route | `POLICY_ROUTING` | non-default `ip rule` entries on Linux (§5.2) |
| dns | `DNS_FAKEIP` / `DNS_HIJACKED` / `DNS_UDP_INTERCEPTED` / `DNS_DUALSTACK_SPLIT` / `DNS_NO_REFERENCE` / `DNS_SKIPPED` | see §6.1 |
| tcp | `TCP_FAIL` / `TCP_ANSWERED_LOCALLY` / `TCP_VIA_ENV_PROXY` / `TCP_DIRECT_BLOCKED_PROXY_OK` | see §6.2, §6.8 |
| l7 | `L7_SWALLOWED` / `L7_BANNER_OK` / `L7_BANNER_FAIL` / `L7_BANNER_SKIPPED` | see §6.3 |
| tls | `TLS_OK` / `TLS_UNVERIFIED` / `TLS_MITM` / `TLS_FAIL` / `TLS_SKIPPED` / `TLS_DIRECT_BLOCKED_PROXY_OK` / `TLS_VIA_PROXY_FAIL` | see §6.4, §6.8 |
| http | `HTTP_OK` / `HTTP_AUTH_REQUIRED` / `HTTP_4XX` / `HTTP_5XX` / `HTTP_FAIL` / `HTTP_SKIPPED` / `HTTP_DIRECT_BLOCKED_PROXY_OK` | see §6.5, §6.8 |
| ws | `WS_OK` / `WS_NOT_OFFERED` / `WS_FAIL` | see §6.6 |
| sse | `SSE_OK` / `SSE_NOT_OFFERED` / `SSE_FAIL` | see §6.7 |
| ktrace | `KTRACE_LOCAL_DROP` / `KTRACE_SYN_NO_REPLY` / `KTRACE_RST_RECEIVED` / `KTRACE_TUN_HANDLED` / `KTRACE_ROUTE_MISMATCH` / `KTRACE_DST_REWRITTEN` / `KTRACE_UNAVAILABLE` | only with `--ebpf`, see §7 |
| process | `PROC_TRAFFIC_FAKEIP` / `PROC_TRAFFIC_TAILSCALE` / `PROC_SPLIT_PATH` / `PROC_NO_SOCKETS` / `PROC_INSPECT_FAILED` | `--pid` / `--proc` mode; with `--watch` the first three also count the connections of the window |
| process | `PROC_CONN_FAILURES` | with `--watch`: connections that never came up, by destination |

### Route semantics (`netparse.IsTunnelHijackRoute`)

A routing-table entry counts as a tunnel hijack if and only if:

1. the prefix length is ≤ 12 (proxy clients grab the default route with a
   `/1`…`/12` ladder instead of touching `default`)
2. the block is **not entirely inside** a reserved block (`0/8`, `10/8`,
   `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.168/16`,
   `198.18/15`, `224/4`, `240/4`, `255.255.255.255/32`) — this rule correctly
   excludes `127`, `100.64/10` and `192.168.0`
3. the egress interface is a tunnel device (`utun*` / `tun*` / `tap*` / `ppp*` /
   `tailscale*` / `wg*` / `zt*` …) or the gateway is a fake-IP / CGNAT address

The BSD `netstat` classful abbreviations (`1` means `1.0.0.0/8`, `128.0` means
`128.0.0.0`) are expanded by hand in `netparse.ParseBSDNetwork` —
`net.ParseIP("1")` fails, and these happen to be the most important entries in
mihomo's ladder.

### Interface ownership (`diagnose.AttributeInterface`)

See §5.1. It emits `Attribution{Owner, Kind, PID, Confidence, Basis, Evidence}`;
`Basis` prints the raw evidence (interface name + kind + address + gateway +
system network service) so a human can double-check the inference, and
`Evidence` says whether that evidence was a heuristic or the kernel itself
(`heuristic` / `proc-fdinfo`, §5.2). `AttributeInterface` is the heuristic-only
form; `AttributeInterfaceWithHolder` takes the optional `TUNHolder`.

---

## 9. Rendering (`internal/render`)

### Terminal topology

Thirteen sections in path order, connected by `│`, each item marked with
`✓` / `✗` / `⚠` / `•`:

```
[1]  Process
[2]  Env Proxy
[3]  System Proxy
[4]  Agents
[5]  DNS
[6]  Route
[7]  Interface
[8]  TCP
[9]  Banner
[10] TLS
[11] HTTP/1.1 & HTTP/2
[12] WebSocket Upgrade
[13] SSE

Findings (sorted by severity)
Verdict
```

Process mode (`--pid` / `--proc`) prints only [1]–[4]: there is no target to
trace, and eleven empty sections would only bury the socket list.

With `--ebpf` a "Kernel Trace (eBPF)" section follows [8] TCP, or [4] in process
mode; without it the output is unchanged.

Colour: critical=red, warn=yellow, ok=green, dim=grey; disabled automatically
with `--no-color` or when stdout is not a TTY.

Text follows the language selection of §4.1: section titles and the `title` /
`detail` / `action` of a finding change with the language, `code` and every
structured field do not.

### JSON

`--json` emits the full `Report` plus the `attribution` block; every field has a
`json` tag, so it can be fed straight to CI or to another agent.

---

## 10. Privacy and safety

- **Read-only by default**: no config is written, no route changed, no proxy
  setting touched, no process restarted. An explicit `--ebpf` temporarily loads
  observation-only eBPF programs; they never drop, change or redirect traffic
  and the kernel unloads them when the helper ends (§7).
- **No secrets printed**: `--json` contains no API key, subscription URL or
  configuration file content; process command lines only carry the `comm` /
  `args` from `ps` (which may include a config *path*, never its content).
- **Predictable probing targets**: TCP/TLS/HTTP/WS/SSE probes only touch the
  target the user named; DoH only talks to three fixed public resolvers
  (`1.1.1.1` / `8.8.8.8` / `9.9.9.9`) and can be turned off with `--no-doh`.
- Every external command has a timeout (5s by default), so nothing that hangs
  can stall the whole report.

### 10.1 Two-layer redaction (`internal/redact`)

Redaction runs **after every probe has finished and before rendering**, so the
credentials the probes actually dialled with are never affected — and never
survive into the report.

**Layer 1 — credential scrubbing (always on, cannot be disabled).** `reflect`
walks every string field of the `Report`, and `Agents[].Args` is handled
separately:

- URL userinfo → `***` (or `***:***`)
- sensitive query parameters (`token` / `access_token` / `api_key` / `secret` /
  `password` / `auth` / `sig` / `signature` and their compound spellings) → `***`
- credential-looking command line values such as `--token xxx` /
  `--api-key=xxx` → `***`

**Layer 2 — share-safe output (`--redact` / `--share`).** On top of layer 1:

- MAC addresses → `<redacted-mac>`; home directories `/Users/<name>` and
  `/home/<name>` → `~`
- OS account names → `<redacted-user>` (system accounts such as `root`,
  `nobody` and `www-data` are left alone)
- host names → `<internal-domain#N>`, **fail-closed**: every name is private unless
  it is the public target, a well-known public service or a standard mDNS zone.
  A target that is a bare name, an internal name or served by split DNS is
  private too. Names match on label boundaries, never as substrings
- the local machine's name and proxy hops in `Via` / `X-Cache` →
  `<redacted-host>`
- IP addresses become **stably numbered per-report** placeholders by class:
  RFC 1918 → `<lan-ip#N>`, RFC 6598 and the Tailscale IPv6 block →
  `<cgnat-ip#N>`, every other public address → `<pub-ip#N>`

Every string field is covered by default. The only exceptions are the enum-like
fields listed in `machineFields` (`code`, `severity`, `kind`, …), which consumers
match on and which never hold machine data. `TestShareNoFieldLeaks` puts private
values into every other field and checks both output formats, so a new field
cannot silently escape redaction.

Layer 2 deliberately keeps the diagnostic semantics intact: loopback,
unspecified, **fake-IP blocks** (including anything the user added with
`--fakeip-range`) and public resolver addresses are printed verbatim — they are
locally synthesised evidence, they identify nobody, and they are the core of
most findings. Every other address becomes a token that is consistent within
one report, so "DNS said X, the route to X went through Y" still reads
correctly after redaction.

The egress attribution (`Attribution.Owner` / `Basis`) lives outside the
`Report` but is rendered next to it, so it is registered with the same
`Redactor` through `Redactor.AddValue` to keep the numbering consistent with the
report.

---

## 11. Testing strategy

| Layer | Approach |
| --- | --- |
| Parsers | table-driven unit tests whose fixtures follow the shape of real `scutil` / `route` / `ifconfig` / `netstat` / `lsof` / `ps` / `ip` / `ss` / `resolvectl` output, with fictional identifying values |
| DNS messages | a hand-built response constructor covering A / AAAA / CNAME / name compression / compression loops / truncation / every RCODE |
| Probes | local `net.Listen` + `httptest` (self-signed TLS, HTTP/2, WS echo, SSE stream) for end-to-end verification, including a "TCP answered, then silence" swallowed-connection reproduction |
| Rule engine | per-rule severity / code assertions plus `Analyze` ordering and verdict |
| Rendering | assert key sections / markers / no ANSI (`--no-color`) / deserialisable JSON |
| Redaction | table-driven tests: URL userinfo, sensitive query parameters, credential flags, MAC / home directory / username / intranet domains, IP classification and numbering stability, and that fake-IP plus public resolver addresses survive verbatim |
| Bilingual | catalogue completeness (identical key sets for `en` / `zh`), language resolution precedence, unknown values falling back to English |
| Collectors | live smoke tests: every method must return within its timeout; `ProcessSockets` must never return another process's sockets |
| Linux signals | a fake procfs tree for the `fdinfo` scan, plus a live verification that needs no CI workflow change: on GitHub Actions (or with `NETPATH_DOCTOR_LIVE=1`) an unprivileged driver runs a privileged helper through passwordless sudo, which must attribute a TUN held by a known child process with `high` / `proc-fdinfo`; the driver itself then scans a root-owned TUN and must degrade to the heuristic. A real `--redact` report (text and JSON) must not contain the runner's host name, user name or addresses |
| Kernel trace | protocol, rules, degradation (a fake helper for every reason) and redaction run on any platform; the object is recompiled and compared, its program types and helper functions are checked; the programs themselves are compiled against a fake kernel and driven through the timings that decide attribution — a closed but readable socket, unreadable socket memory, a reader during the publication of an ambiguity, an ambiguity published inside the helper that removes an entry, a new owner that registers while an entry is being removed, a connection that starts on the same socket before and after a removal is committed, and a full record of ambiguous addresses (`ebpf/bpf/stub`, run by `go test ./bpf/`); the real programs run in network namespaces on hosted runners and in virtual machines with 6.1 and stable kernels, on amd64 and arm64 (`ebpf/integration`) |
| Cross-platform | `go build ./...` clean for `GOOS=linux GOARCH=amd64|arm64`, `GOOS=darwin GOARCH=arm64|amd64` and `GOOS=windows`; `go test -race ./...` green |

---

## 12. Known limitations

- raw UDP DNS does A/AAAA only: no TCP fallback (the `TC` bit) and no DNSSEC
  validation
- DoH supports GET (RFC 8484) only, not POST
- the Linux `resolvectl` parser does not cover every `DNSOverTLS` / `DNSSEC`
  field
- macOS `lsof` cannot see the listening ports of root processes, so
  `ENV_PROXY_DEAD` is decided by the visible listeners *and* the TCP liveness
  probe together (§6.8)
- interface ownership is a heuristic inference on macOS; on Linux it is a
  kernel fact whenever `/proc/<pid>/fdinfo` can be read, and falls back to the
  heuristic for processes the caller may not inspect (§5.2)
- `rtt_ms` / `retransmits` are Linux-only: macOS exposes no per-socket RTT
  through a standard-library call, so both fields are omitted there
- layer 2 redaction is pseudonymisation, not anonymisation: numbering is stable
  within one report and uncorrelatable across reports, but the report still
  reveals structural facts such as "how many intranet addresses" and "how many
  public addresses", plus product names and certificate organisation names
