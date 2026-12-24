[English](README.md) | 简体中文

# NetPath-Doctor

[![CI](https://github.com/Triple-Z/netpath-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Triple-Z/netpath-doctor/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.23-00ADD8?logo=go&logoColor=white)](go.mod)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](go.mod)
[![License](https://img.shields.io/badge/license-MITNC-blue)](LICENSE)

多代理共存下的 AI 工具链网络诊断器。

NetPath-Doctor 把整条链路画出来——进程 → 环境变量代理 → 系统代理 → DNS → 路由 →
出口网卡 → TCP → 应用层首包 → TLS → HTTP/1.1 & HTTP/2 → WebSocket → SSE——
并指出它在哪一层被劫持、冲突或吞掉。

![netpath-doctor github.com:22 —— fake-IP TUN 吞掉 SSH](docs/assets/demo-topology.svg)

<sub>输出有删减。这里 TCP 能连上，但 SSH 服务器的欢迎信息一直没有返回，工具等待超时后判定流量被本机 TUN 拦截，因此整个过程约 8 秒。</sub>

## 为什么需要它

Tailscale、Clash/Mihomo 的 fake-IP TUN、会 MITM TLS 的企业 VPN、shell 里的
`HTTP_PROXY`——这些东西完全可以同时在线。在这样的机器上，「AI 工具连不上」几乎
从来不是单纯的 DNS 问题：

| 症状 | 真实原因 |
| --- | --- |
| `git push` 走 SSH 卡死，同一域名 HTTPS 正常 | Fake-IP TUN 在 `:22` 上本地应答了 SYN，一个字节都没转发 |
| Claude Code / Codex / OpenCode / Cursor 流式输出到一半卡住 | 链路上有设备缓冲或截断了 SSE 流 |
| MCP server 的 SSE / WebSocket 连上了，然后就没声音 | Upgrade 被中间设备接受，或者流没有被保活 |
| `curl` 正常，IDE 不正常 | 同一域名，代理来源不同：shell 读 `HTTP_PROXY`，GUI 应用读系统代理 |
| 一半请求成功、一半超时 | 分流规则不一致：部分连接走真实 IP，部分走 fake-IP |
| TLS 偶发失败 | 防火墙或抓包工具替换了证书 |
| 本地 MCP server 连不上 | `NO_PROXY` 没覆盖 `localhost`，请求被送进了代理 |

这些问题通常靠「关掉某个代理试试」来排查。NetPath-Doctor 改为逐层实测，
直接告诉你要改哪一层。

## 核心特性

- **单个静态二进制，零第三方依赖。** 只用 Go 标准库，`CGO_ENABLED=0` 构建，
  无运行时资源文件。默认运行全程只读：不写配置、不改路由、不动代理设置、不重启
  任何进程。只有显式传 `--ebpf` 时，才会临时加载仅用于观测的 eBPF 程序；它不丢弃、
  不改写、不重定向流量，辅助程序退出后由内核自动卸载。
- **三路 DNS 对照。** 系统解析器（普通应用看到的结果）、对每个已配置 nameserver
  的裸 UDP/53 查询、以及 TLS 校验过的 DoH 参考答案——DoH 的传输层钉死到字面量
  IP，fake-IP TUN 无法伪造。三份答案放在一起，才能区分「resolver 配置问题」与
  「网络路径上的透明劫持」。
- **Fake-IP、劫持与双栈分裂识别。** 内置代理客户端常用的 fake-IP 段——IPv4
  `198.18.0.0/15`、`198.18.0.0/16`、`240.0.0.0/4`、`192.0.0.0/24`，IPv6
  `fc00::/18`（mihomo）与 `fdfe:dcba:9876::/96`（sing-box）——并可用
  `--fakeip-range` 追加自定义段。对应结论：`DNS_FAKEIP`、`DNS_HIJACKED`、
  `DNS_UDP_INTERCEPTED`，以及 `DNS_DUALSTACK_SPLIT`（fake-IPv4 与真实公网 IPv6
  并存时，优先 IPv6 的客户端会静默绕过 TUN）。
- **路由与虚拟网卡归属。** macOS 侧 `utun*` + `route -n get` + 完整路由表；
  Linux 侧 `ip route`、`ip rule` 策略路由、`tun*` / `tailscale0` / `wg*` 与 sysfs
  网卡分类。再结合进程列表与 macOS 网络服务名，给出出口网卡背后的守护进程
  ——Clash/Mihomo、Surge、sing-box、Tailscale、WireGuard、OpenVPN、AnyConnect、
  GlobalProtect、FortiClient、Zscaler、Netskope、WARP、ZeroTier、Shadowrocket、
  Xray/V2Ray、mitmproxy/Charles/Fiddler/Proxyman——并附置信度与判断依据。在
  Linux 上，只要内核能回答，归属就不是猜的：`/proc/<pid>/fdinfo` 会写出该描述符
  绑定到哪张网卡，报告据此给出 `high` 置信度并写明读的是哪个文件；读不到（别的
  用户的进程、受限策略）时沿用原有启发式，不报错。
- **分层协议探针。** TCP（直连 **与** 经环境变量代理两条真实链路，支持 HTTP
  `CONNECT` Basic 认证与 SOCKS5 RFC 1929 用户名/密码）→ TLS（证书链、Issuer、
  MITM 特征串）→ HTTP/1.1 与 HTTP/2 → WebSocket RFC 6455 升级 → SSE 保活。
  `401`/`403` 会被判为「链路通、缺鉴权」，而不是网络故障。在 Linux 上，TCP 探针
  还会在关闭套接字前读取内核 `TCP_INFO`，输出 `rtt_ms` 与 `retransmits`；经环境
  变量代理的那条链路会明确标注为「到代理这一跳」，绝不会被说成到目标的 RTT；拿不到
  的平台则省略这两个字段，而不是输出一个误导性的 0。
- **TUN 吞端口的经典判定。** 对服务端先发言的端口（SSH、FTP、SMTP、IMAP、MySQL、
  PostgreSQL、Redis、MongoDB……）在握手后读取首包。TCP 成功但应用层沉默即
  `L7_SWALLOWED`；此外还会主动给出 `PORT_NONHTTP_ON_TUN` 预警，不必等超时。
- **Linux 内核证据（可选）。** `--ebpf` 展示内核对连接做了什么：SYN 从哪张网卡
  发出、有没有回应、从哪里回来，以及数据包是不是被本机丢掉、原因是什么。`--watch`
  列出运行中进程新建的连接，短连接也不漏。需要 Linux 6.1+ 与
  [单独安装的辅助程序](docs/ebpf.zh-CN.md)；没有安装或权限不足时，原有诊断照常进行，
  并说明缺什么。
- **双层隐私保护。** 代理 URL、Query 参数与进程启动参数里的凭据，在任何输出中
  都会被常驻抹除。`--redact`（别名 `--share`）在此之上把地址、用户名、家目录、
  MAC 与私有主机名（split-DNS、搜索域、`NO_PROXY`、代理地址）替换成报告内一致
  编号的伪匿名占位符（`<lan-ip#1>`、`<internal-domain#2>`……），同时保留回环、
  fake-IP 与公共解析器地址原文——便于贴进 Issue，又不损失排障证据。
- **原生中英双语、机器可读。** `--lang en|zh`、`NETPATH_LANG`，或跟随系统
  `LANG` / `LC_ALL`（英文兜底）。`--json` 输出字段稳定的完整报告，AI Agent 可以
  自己跑诊断并按结论行动。

## 安装

### 预编译二进制

每个 Release 都提供 `darwin` 与 `linux` 的 `amd64` / `arm64` 静态二进制，以及
`checksums.txt`：

```sh
# 从 https://github.com/Triple-Z/netpath-doctor/releases 取对应平台的归档
tar -xzf netpath-doctor_<version>_<os>_<arch>.tar.gz
install -m 0755 netpath-doctor ~/.local/bin/netpath-doctor
```

Linux 上可选的 eBPF 辅助程序单独打包为
`netpath-doctor-ebpf_<version>_linux_<arch>.tar.gz`，安装与授权见
[docs/ebpf.zh-CN.md](docs/ebpf.zh-CN.md)。

### go install

```sh
go install github.com/Triple-Z/netpath-doctor/cmd/netpath-doctor@latest
```

> **注意** —— 模块路径区分大小写：`Triple-Z` 必须与 GitHub owner 完全一致、
> 全小写。任何其它写法都会导致 `go install` 失败或拉错模块。

### 从源码构建

```sh
git clone https://github.com/Triple-Z/netpath-doctor.git
cd netpath-doctor
make build                              # 输出 bin/netpath-doctor
make install INSTALL_DIR=~/.local/bin   # 或默认装到 GOBIN / GOPATH/bin
```

## 快速开始

```sh
netpath-doctor api.anthropic.com        # AI API 链路，默认按 HTTPS
netpath-doctor http://example.com       # 明文 HTTP 链路
netpath-doctor github.com:22            # 非 HTTP 端口被 fake-IP TUN 吞掉
netpath-doctor --json api.openai.com    # 机器可读报告
netpath-doctor --proc opencode          # 列出该进程的全部套接字并分类
netpath-doctor --ebpf github.com:22     # Linux：内核对这条连接做了什么？
```

完整参数见 `netpath-doctor -h`：`--port`、`--path`、`--timeout`、
`--ws` / `--ws-path`、`--sse` / `--sse-path` / `--sse-hold`、
`--doh` / `--no-doh`、`--no-udp`、`--no-http`、`--tls` / `--no-tls`、
`--insecure`、`--fakeip-range`、`--max-ips`、`--no-color`、`--lang`、
`--redact` / `--share`、`--ebpf` / `--ebpf-helper` / `--watch`、`--version`。

## 真实场景

**AI API 流式输出到一半卡死**

```sh
netpath-doctor api.anthropic.com --sse --sse-path /v1/messages
netpath-doctor --ws --ws-path /realtime wss://api.example.com
```

SSE 探针会在 `--sse-hold`（默认 2 秒）窗口内保持流打开，报告收到多少事件、流是否
仍然存活；WebSocket 探针做真正的 RFC 6455 升级并校验 `Sec-WebSocket-Accept`。
中途断流会落到 `SSE_FAIL` / `WS_FAIL`，并指出断在哪一层。

**SSH 被 fake-IP TUN 吞掉**

```sh
netpath-doctor github.com:22
```

`DNS_FAKEIP` + `TCP_ANSWERED_LOCALLY` + `L7_SWALLOWED` + `PORT_NONHTTP_ON_TUN`
就是它的签名：SYN 在不到一毫秒内被本机 TUN 应答，之后再无任何数据。用同一域名的
443 对比（`netpath-doctor github.com --port 443`）即可确认——HTTPS 正常就说明
TUN 在吞端口，加一条 `DIRECT` 规则即可。

**诊断一个已经卡住的进程**

```sh
netpath-doctor --pid 20005
netpath-doctor --proc claude
```

进程模式列出该进程的全部套接字，对每个对端做分类（fake-IP、Tailscale/CGNAT、
回环），并标出分流不一致（`PROC_SPLIT_PATH`）与 fake-IP 流量
（`PROC_TRAFFIC_FAKEIP`），无需追踪目标。

**SYN 到底被谁吞了（Linux）**

```sh
netpath-doctor --ebpf github.com:22
netpath-doctor --ebpf --proc claude --watch 10s
```

无论是本机防火墙规则、VPN 还是远端的问题，表面上都只是超时。有了内核证据，就能区分
`KTRACE_LOCAL_DROP`（被本机丢弃，并给出原因）与 `KTRACE_SYN_NO_REPLY`（已从某张网卡
发出，但没有回应）。

**切换语言与安全分享**

```sh
netpath-doctor --lang zh api.openai.com
netpath-doctor --lang zh --redact api.openai.com   # 用于贴进 Issue
netpath-doctor --json --redact api.openai.com      # 同上，喂给 Agent
```

`--redact` 会保留 fake-IP 证据——那正是这份报告的重点——只对能标识你或你所在网络
的信息做伪匿名。你指定的公共目标、常见公共服务、产品名与证书里的组织名会保留，
公开发布前请先快速检查一遍。

> **v0.1.0** 的 `--redact` 可能输出 split-DNS 域名（例如 tailnet 名）和部分私有
> 地址。分享报告前请升级到 v0.1.1 或更高版本。

## 支持平台

| 平台 | 采集层 | 应用层探针 |
| --- | --- | --- |
| macOS | 完整：`scutil`、`route`、`ifconfig`、`netstat`、`lsof`、`dscacheutil`、`networksetup`、`ps` | 完整 |
| Linux | 路由与网卡：`ip route`、`ip rule`、`resolvectl`、sysfs、`ss`、`/proc`、`ps`；TUN 归属读 `/proc/<pid>/fdinfo`；内核 `TCP_INFO` 的 RTT 与重传；可选 eBPF 观测（6.1+，`amd64` / `arm64`） | 完整 |
| 其它 | 返回明确的 unsupported 错误 | 完整 |

在不受支持的平台上，OS 采集会给出明确错误，而 DNS / TCP / TLS / HTTP / WebSocket /
SSE 探针照常工作，仍然能拿到应用层结论。

macOS 没有可通过标准库读取的每套接字 RTT，因此该平台上 `rtt_ms` 与 `retransmits`
直接省略，而不是猜一个值。

## 文档

- [架构设计（简体中文）](docs/architecture.zh-CN.md) · [Architecture (English)](docs/architecture.md)
- [用 eBPF 做内核观测](docs/ebpf.zh-CN.md)：安装、权限、开销与已测试环境
- [贡献指南](CONTRIBUTING.md) · [安全策略](SECURITY.md)
- [终端演示资源](docs/assets)

## Roadmap

- **更多内核证据。** DNS 查询的真实去向，以及其他软件已挂载的 eBPF 程序盘点。
- **`--preset ai`。** 一条命令跑完整个 AI 工具链矩阵（Anthropic、OpenAI、GitHub、
  npm、PyPI、MCP 端点），输出单张通过/失败表。
- **Windows TUN 采集器。** 基于 WFP 的网卡与路由采集，让同一份报告在 Windows 上
  可用；探针本身已经可以。

## License

[MITNC —— MIT + NO CLAUDE License](LICENSE)。可自由使用、修改与再分发，附一条
除外条款，具体以 `LICENSE` 文件为准。仅 `ebpf/bpf` 目录里的 eBPF 程序采用
[`MIT OR GPL-2.0-only`](ebpf/bpf/LICENSE)。
