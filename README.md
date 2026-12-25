English | [简体中文](README.zh-CN.md)

# NetPath-Doctor

[![CI](https://github.com/Triple-Z/netpath-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Triple-Z/netpath-doctor/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.23-00ADD8?logo=go&logoColor=white)](go.mod)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](go.mod)
[![License](https://img.shields.io/badge/license-MITNC-blue)](LICENSE)

Network path diagnosis for AI toolchains on a machine where several network
agents are running at once.

NetPath-Doctor draws the whole path — process → environment proxy → system
proxy → DNS → route → egress interface → TCP → application banner → TLS →
HTTP/1.1 & HTTP/2 → WebSocket → SSE — and names the layer where it was
hijacked, conflicted, or swallowed.

![netpath-doctor github.com:22 — a fake-IP TUN swallowing SSH](docs/assets/demo-topology.svg)

<sub>Output abridged. TCP connects here, but the SSH server's banner never comes
back; the tool waits for the timeout, then concludes the traffic was intercepted
by the local TUN — which is why the whole run takes about 8 seconds.</sub>

## Why

Tailscale, a Clash/Mihomo fake-IP TUN, a corporate VPN that MITMs TLS, and
`HTTP_PROXY` in your shell can all be live at the same time. On such a machine
"the AI tool cannot connect" is almost never a plain DNS problem:

| Symptom | What is actually happening |
| --- | --- |
| `git push` over SSH hangs, HTTPS to the same host is fine | The fake-IP TUN answered the SYN on `:22` locally and never forwarded a byte |
| Claude Code / Codex / OpenCode / Cursor streams, then stalls | Something on the path buffers or truncates the SSE stream |
| An MCP server over SSE or WebSocket connects, then goes quiet | The upgrade was accepted by a middlebox, or the stream is not being kept alive |
| `curl` works, the IDE does not | Same host, different proxy source: `HTTP_PROXY` in the shell, system proxy in the GUI app |
| Half the requests succeed, half time out | Split rules: some connections take the real IP, some take the fake IP |
| TLS fails intermittently | A firewall or capture tool replaced the certificate |
| A local MCP server is unreachable | `NO_PROXY` does not cover `localhost`, so the request went into the proxy |

Every one of these is normally debugged by toggling proxies and guessing.
NetPath-Doctor measures each layer instead and tells you which one to change.

## Key Features

- **One static binary, zero dependencies.** Go standard library only,
  `CGO_ENABLED=0`, no runtime assets. A default run is read-only throughout: it
  never writes a config file, never changes a route, never touches a proxy
  setting, never restarts a process. Only an explicit `--ebpf` temporarily loads
  eBPF programs, which observe and never drop, change or redirect traffic; the
  kernel unloads them when the helper process ends.
- **Three-way DNS comparison.** The system resolver (what an ordinary
  application sees), a raw UDP/53 query to every configured nameserver, and a
  TLS-validated DoH reference answer whose transport is pinned to a literal IP
  so a fake-IP TUN cannot forge it. The three answers together separate
  "resolver misconfiguration" from "transparent interception on the network
  path".
- **Fake-IP, hijack and dual-stack detection.** Built-in ranges for the
  fake-IP blocks proxy clients hand out — IPv4 `198.18.0.0/15`,
  `198.18.0.0/16`, `240.0.0.0/4`, `192.0.0.0/24`, IPv6 `fc00::/18` (mihomo) and
  `fdfe:dcba:9876::/96` (sing-box) — plus `--fakeip-range` for anything else.
  Reports `DNS_FAKEIP`, `DNS_HIJACKED`, `DNS_UDP_INTERCEPTED` and
  `DNS_DUALSTACK_SPLIT` (fake IPv4 next to a real public IPv6, where
  IPv6-preferring clients silently bypass the TUN).
- **Route and virtual-interface ownership.** macOS `utun*` with `route -n get`
  and the full routing table, Linux `ip route`, `ip rule` policy routing,
  `tun*` / `tailscale0` / `wg*` and sysfs interface classification. Combined
  with the process list and macOS network services it names the daemon behind
  the egress interface — Clash/Mihomo, Surge, sing-box, Tailscale, WireGuard,
  OpenVPN, AnyConnect, GlobalProtect, FortiClient, Zscaler, Netskope, WARP,
  ZeroTier, Shadowrocket, Xray/V2Ray, mitmproxy/Charles/Fiddler/Proxyman — with
  a confidence level and the evidence it used. On Linux the owner is not a
  guess when the kernel can be asked: `/proc/<pid>/fdinfo` names the interface a
  TUN descriptor is bound to, so the report says `high` confidence and quotes
  the file it read. When that file cannot be read (another user's process, a
  restrictive policy) the heuristic is used unchanged and nothing fails.
- **Layered protocol probes.** TCP (direct *and* through the environment
  proxy, with HTTP `CONNECT` Basic auth and SOCKS5 RFC 1929 user/password) →
  TLS (chain, issuer, MITM fingerprinting) → HTTP/1.1 and HTTP/2 → WebSocket
  RFC 6455 upgrade → SSE keep-alive. `401`/`403` is reported as "path is fine,
  you lack credentials" instead of a network fault. On Linux the TCP probe also
  reads the kernel's `TCP_INFO` before it closes the socket and reports
  `rtt_ms` and `retransmits`; a probe that went through the environment proxy is
  labelled as the hop to the proxy, never as the RTT to the target, and a
  platform that cannot answer omits both fields instead of printing a zero.
- **The classic TUN-swallow verdict.** On server-speaks-first ports (SSH, FTP,
  SMTP, IMAP, MySQL, PostgreSQL, Redis, MongoDB, …) it reads the banner after
  the handshake. TCP up, application layer silent → `L7_SWALLOWED`, with a
  proactive `PORT_NONHTTP_ON_TUN` warning before you even wait for the timeout.
- **Kernel evidence on Linux (optional).** `--ebpf` shows what the kernel did
  with a connection: which interface the SYN left through, whether and where an
  answer came back, and whether this machine dropped the packet itself and why.
  `--watch` lists the connections a running process opens, short-lived ones
  included. It needs Linux 6.1+ and a
  [separately installed helper](docs/ebpf.md); without it, or without the
  permission for it, the normal diagnosis runs unchanged and says what is
  missing.
- **Two-layer privacy.** Credentials in proxy URLs, query parameters and
  process arguments are scrubbed from every report, always. `--redact`
  (alias `--share`) additionally pseudo-anonymises addresses, usernames, home
  directories, MAC addresses and private host names (split DNS, search domains,
  `NO_PROXY`, proxies) into stable per-report tokens (`<lan-ip#1>`,
  `<internal-domain#2>`, …) while keeping loopback, fake-IP and public-resolver
  addresses verbatim — so the report can be shared in an issue and still reads
  consistently.
- **Bilingual, machine-readable.** `--lang en|zh`, `NETPATH_LANG`, or the
  system `LANG` / `LC_ALL` (English is the fallback). `--json` emits the whole
  report with stable field names, so an AI agent can run the diagnosis itself
  and act on the findings.

## Installation

### Prebuilt binaries

Every release ships static binaries for `darwin` and `linux` on `amd64` and
`arm64`, plus a `checksums.txt`:

```sh
# pick the archive for your platform from
# https://github.com/Triple-Z/netpath-doctor/releases
tar -xzf netpath-doctor_<version>_<os>_<arch>.tar.gz
install -m 0755 netpath-doctor ~/.local/bin/netpath-doctor
```

The optional eBPF helper for Linux is an archive of its own,
`netpath-doctor-ebpf_<version>_linux_<arch>.tar.gz`; see
[docs/ebpf.md](docs/ebpf.md) for installation and permissions.

### go install

```sh
go install github.com/Triple-Z/netpath-doctor/cmd/netpath-doctor@latest
```

> **Note** — the module path is case-sensitive: keep `Triple-Z` exactly as
> written, lower-case, matching the GitHub owner. `go install` will fail or
> fetch the wrong module on any other spelling.

### From source

```sh
git clone https://github.com/Triple-Z/netpath-doctor.git
cd netpath-doctor
make build                              # bin/netpath-doctor
make install INSTALL_DIR=~/.local/bin   # or GOBIN / GOPATH/bin by default
```

## Quick Start

```sh
netpath-doctor api.anthropic.com        # AI API path, HTTPS by default
netpath-doctor http://example.com       # plaintext HTTP path
netpath-doctor github.com:22            # non-HTTP port behind a fake-IP TUN
netpath-doctor --json api.openai.com    # machine-readable report
netpath-doctor --proc opencode          # every socket of a running process
netpath-doctor --ebpf github.com:22     # Linux: what did the kernel do with it?
```

Run `netpath-doctor -h` for the full flag list: `--port`, `--path`,
`--timeout`, `--ws` / `--ws-path`, `--sse` / `--sse-path` / `--sse-hold`,
`--doh` / `--no-doh`, `--no-udp`, `--no-http`, `--tls` / `--no-tls`,
`--insecure`, `--fakeip-range`, `--max-ips`, `--no-color`, `--lang`,
`--redact` / `--share`, `--ebpf` / `--ebpf-helper` / `--watch`, `--version`.

## Real-World Examples

**An AI API that streams and then stalls**

```sh
netpath-doctor api.anthropic.com --sse --sse-path /v1/messages
netpath-doctor --ws --ws-path /realtime wss://api.example.com
```

The SSE probe holds the stream open for `--sse-hold` (2 s by default) and
reports how many events arrived and whether the stream was still open; the
WebSocket probe performs a real RFC 6455 upgrade and validates
`Sec-WebSocket-Accept`. A path that dies mid-stream shows up as `SSE_FAIL` or
`WS_FAIL` with the layer that broke.

**SSH swallowed by a fake-IP TUN**

```sh
netpath-doctor github.com:22
```

`DNS_FAKEIP` + `TCP_ANSWERED_LOCALLY` + `L7_SWALLOWED` + `PORT_NONHTTP_ON_TUN`
is the signature: the SYN was answered by the local TUN in under a millisecond
and nothing ever came back. Confirm by comparing the same host on 443
(`netpath-doctor github.com --port 443`); if HTTPS works, the TUN is eating the
port and a `DIRECT` rule fixes it.

**A process that is already stuck**

```sh
netpath-doctor --pid 20005
netpath-doctor --proc claude
```

Process mode lists every socket of the process, classifies each peer (fake-IP,
Tailscale/CGNAT, loopback) and flags split paths (`PROC_SPLIT_PATH`) and
fake-IP traffic (`PROC_TRAFFIC_FAKEIP`) without tracing a target.

**Which part of the path swallows the SYN (Linux)**

```sh
netpath-doctor --ebpf github.com:22
netpath-doctor --ebpf --proc claude --watch 10s
```

A plain timeout looks the same whether a local firewall rule, a VPN or the remote
end is to blame. With the kernel evidence it becomes `KTRACE_LOCAL_DROP` (this
machine dropped it, with the reason) or `KTRACE_SYN_NO_REPLY` (it left through
this interface and nothing came back).

**Switch language, share safely**

```sh
netpath-doctor --lang zh api.openai.com
netpath-doctor --lang zh --redact api.openai.com   # for sharing in an issue
netpath-doctor --json --redact api.openai.com      # same, for an agent
```

`--redact` keeps the fake-IP evidence — that is the whole point of the report —
and only pseudonymises what identifies you or your network. The public target you
asked about, well-known public services, product names and certificate
organisation names stay readable, so skim the report before you post it.

> **v0.1.0** could print split-DNS domains (such as a tailnet name) and some
> private addresses with `--redact`. Upgrade to v0.1.1 or later before sharing.

## Supported Platforms

| Platform | Collection | Application-layer probes |
| --- | --- | --- |
| macOS | Full: `scutil`, `route`, `ifconfig`, `netstat`, `lsof`, `dscacheutil`, `networksetup`, `ps` | Full |
| Linux | Routing and interfaces: `ip route`, `ip rule`, `resolvectl`, sysfs, `ss`, `/proc`, `ps`; TUN ownership from `/proc/<pid>/fdinfo`; kernel `TCP_INFO` RTT and retransmits; optional eBPF trace (6.1+, `amd64` / `arm64`) | Full |
| Anything else | Explicit "unsupported" errors | Full |

On an unsupported platform the OS collection returns clear errors and the DNS,
TCP, TLS, HTTP, WebSocket and SSE probes still run, so you still get an
application-layer verdict.

macOS exposes no per-socket RTT through a standard-library call, so `rtt_ms`
and `retransmits` are simply absent there rather than guessed.

## Documentation

- [Architecture (English)](docs/architecture.md) · [架构设计（简体中文）](docs/architecture.zh-CN.md)
- [Kernel trace with eBPF](docs/ebpf.md): installation, permissions, overhead, tested environments
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)
- [Terminal demo assets](docs/assets)

## Roadmap

- **More kernel evidence.** Where DNS queries really go, and an inventory of the
  eBPF programs other software has attached.
- **`--preset ai`.** One command that runs the whole AI toolchain matrix
  (Anthropic, OpenAI, GitHub, npm, PyPI, MCP endpoints) and prints a single
  pass/fail table.
- **Windows TUN collector.** WFP-based interface and route collection so the
  same report works on Windows; the probes already do.

## License

[MITNC — MIT + NO CLAUDE License](LICENSE). Free to use, modify and
redistribute, with one exclusion: see the `LICENSE` file for the exact terms.
The eBPF programs in `ebpf/bpf`, and only those, are
[`MIT OR GPL-2.0-only`](ebpf/bpf/LICENSE).
