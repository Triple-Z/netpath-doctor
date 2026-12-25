[English](architecture.md) | 简体中文

# NetPath-Doctor 架构设计

> 多代理共存下的 AI 工具链网络诊断器（Go 单二进制 CLI）
> 版本：v0.1（MVP） · 平台：macOS 优先，Linux 基础路由

---

## 1. 要解决的问题

在一台同时跑着 Clash/Mihomo（fake-ip TUN）、Tailscale、Shadowrocket、企业 VPN 的机器上，
「AI 工具链连不上」几乎从来不是单纯的 DNS 问题。典型症状：

| 症状 | 真实原因 |
| --- | --- |
| `git push` 走 SSH 卡死，但同一域名 HTTPS 正常 | Fake-IP TUN 接管了 `:22`，代理只做了 TCP 应答，没有转发 |
| 某进程一半请求正常、一半超时 | 分流规则不一致：部分连接走真实 IP，部分走 fake-IP |
| API Key 报 401/403 | 链路其实是通的，缺的是鉴权 |
| IDE Agent / MCP 长连接断流 | 代理缓冲了流式响应，或 WS Upgrade 被中间设备改写 |
| 本地服务（MCP server）连不上 | `NO_PROXY` 没覆盖 `localhost`，请求被送进代理 |
| TLS 偶发失败 | 企业防火墙 / 抓包工具替换了证书（MITM） |

NetPath-Doctor 的目标：**把「进程 → 环境变量代理 → DNS → 路由 → 网卡 → TCP → 应用层首包 → TLS → HTTP/1.1 & HTTP/2 → WebSocket / SSE」这条链完整画出来，并指出在哪一层被劫持、冲突或吞掉。**

### 非目标

- 不修改任何系统网络/代理设置（全部采集与探测都是只读的；可选的 `--ebpf` 只增加观测，见 §7）
- 不做常驻监控与全机流量统计
- 不做 Windows 采集（应用层探测仍可用）
- 不做自动修复，只给可执行的排查结论

---

## 2. 总体分层

```
                         ┌──────────────────────────────┐
                         │   cmd/netpath-doctor (main)  │
                         └──────────────┬───────────────┘
                                        │
                         ┌──────────────▼───────────────┐
                         │  internal/cli                │
                         │  flags · target 归一化 · 编排 │
                         └───┬────────┬────────┬────────┘
                             │        │        │
        ┌────────────────────▼──┐  ┌──▼────────┐  ┌▼──────────────────┐
        │ internal/platform     │  │ internal/ │  │ internal/render   │
        │ (build-tag 隔离的     │  │ probe     │  │ 终端拓扑图 / JSON │
        │  OS 采集器)           │  │ 分层探针  │  └────────▲──────────┘
        └────────┬──────────────┘  └─────┬─────┘           │
                 │                       │                 │
        ┌────────▼───────────────────────▼────────┐  ┌─────┴────────────┐
        │ internal/parse/{netparse,darwinparse,     │  │ internal/diagnose│
        │                    linuxparse}            │  │ 纯规则引擎       │
        │ 纯解析器（无 build tag，任意平台可单测）   │  └──────────────────┘
        └───────────────────────────────────────────┘
                                │
                         ┌──────▼───────┐
                         │ internal/model│
                         │ 平台无关数据结构│
                         └──────────────┘
```

关键约束：

- **`internal/parse/*` 不带 build tag**，全部是纯函数（输入字符串 → 结构体）。
  因此 `go test ./...` 在 macOS 上就能覆盖 Linux 的 `ip route` / `ip rule` / `resolvectl` 解析。
- **`internal/platform` 是唯一带 build tag 的采集层**，只负责「执行命令 + 调用解析器」。
- **`internal/probe`、`internal/diagnose`、`internal/render` 完全平台无关**。
- **`internal/redact` 在渲染前对 `Report` 做脱敏**（见 §10），`internal/i18n`
  提供零依赖的中英双语目录（见 §4.1）；两者都不引入第三方依赖，也不接触网络。
- **零第三方依赖**（仅标准库），保证 `GOOS=linux go build ./...` 在任何机器上都干净通过。

---

## 3. 目录结构

```
cmd/netpath-doctor/         main，只做 os.Exit(cli.Run(...))
internal/
  model/report.go           Report / Finding / Target / DNSResult / ... 全部结构体
  cli/cli.go                flag 解析、target 归一化、编排、进程模式
  platform/
    platform.go             Collector 接口
    exec.go                 带超时的只读命令执行器
    collector_darwin.go     //go:build darwin
    collector_linux.go      //go:build linux
    collector_other.go      //go:build !darwin && !linux
    ebpf.go                 可选 eBPF 辅助程序的客户端：查找、校验、启动、读取、停止（见 §7）
    cookie_linux.go         //go:build linux   SO_COOKIE，把探针套接字与内核事件对应起来
    tunholder.go            TUNHolder：进程持有 TUN 设备的内核级证据
    tunholder_linux.go      //go:build linux   /proc/<pid>/fdinfo 扫描
  ktrace/                   辅助程序协议、事件 → 连接的纯逻辑，仅标准库（见 §7）
  parse/
    netparse/               IP 分类(fake-ip/CGNAT/…)、代理环境、ps、lsof、路由语义
    darwinparse/            scutil --dns / scutil --proxy / route -n get / ifconfig / netstat -rn / dscacheutil
    linuxparse/             ip route get(JSON+文本) / ip rule / resolv.conf / resolvectl / sysfs / ss / /proc fdinfo
  probe/
    dnsmsg.go               自带 DNS 报文编解码（避免引入第三方依赖）
    dns.go                  system / raw UDP / DoH 三路解析 + 劫持判定
    tcp.go                  TCP 握手、HTTP CONNECT / SOCKS5 代理拨号、Banner、WebSocket、SSE
    tcpinfo_linux.go        //go:build linux   关闭前读 TCP_INFO（RTT + 重传）
    tcpinfo_other.go        //go:build !linux  空实现，字段省略而不是伪造
    http.go                 TLS 握手 + MITM 判定、HTTP/1.1 & HTTP/2
  redact/redact.go          双层脱敏：常驻凭据抹除 + --redact 伪匿名（见 §10）
  i18n/                     零依赖中英双语目录、--lang / NETPATH_LANG / LANG 解析（见 §4.1）
  diagnose/rules.go         纯规则引擎（Report → Findings + Verdict）
  render/                   终端拓扑图 + JSON
ebpf/                       独立 Go 模块：可选辅助程序 netpath-doctor-ebpf（见 §7）
  bpf/                      eBPF 程序、已提交的编译产物，以及在假内核上运行它们的测试桩（stub/），MIT OR GPL-2.0-only
  cmd/netpath-doctor-ebpf/  参数校验与事件输出
  internal/tracer/          加载、挂载、解码、失败归类
  integration/  bench/  testkernel/
docs/
  ebpf.zh-CN.md             内核观测的使用说明（另有英文版）
  architecture.md           架构设计（英文）
  architecture.zh-CN.md     本文件
  assets/                   终端演示 SVG 与 VHS 录屏脚本
```

---

## 4. CLI 设计

```
netpath-doctor [flags] <domain | host:port | url>
netpath-doctor --pid <pid>
netpath-doctor --proc <name>
netpath-doctor --ebpf --pid <pid> --watch <时长>
```

| Flag | 说明 |
| --- | --- |
| `--json` | 机器可读输出（含 `attribution` 块） |
| `--no-color` | 关闭 ANSI 颜色（默认在 TTY 上开启） |
| `--port <n>` | 目标端口；`host:port` / URL 里的端口优先 |
| `--path <p>` | HTTP / WS / SSE 探测用的路径 |
| `--timeout <d>` | 单层超时，默认 8s |
| `--ws` / `--ws-path` | WebSocket Upgrade 探针 |
| `--sse` / `--sse-path` / `--sse-hold` | SSE 流式保活探针 |
| `--no-doh` / `--doh <url>` | 关闭 / 指定 DoH 参考解析器 |
| `--no-udp` | 跳过对上游 nameserver 的裸 UDP 查询 |
| `--no-http` / `--no-tls` / `--tls` | 手工控制应用层探测范围 |
| `--insecure` | 探测时跳过证书校验（证书信息仍会输出） |
| `--fakeip-range <cidr>` | 追加自定义 fake-IP 段（逗号分隔） |
| `--max-ips <n>` | 追踪多少个解析结果，默认 2 |
| `--pid` / `--proc` | 进程模式：列出该进程的全部套接字并分类 |
| `--ebpf` / `--ebpf-helper <路径>` | 同时在内核中观测 TCP 探针，仅 Linux（见 §7） |
| `--watch <d>` | 与 `--ebpf` 和 `--pid` / `--proc` 同用：观察新建连接，最长 60s（见 §7） |
| `--redact` / `--share` | 分享安全输出：伪匿名化地址 / 用户名 / 家目录 / MAC / 私有主机名（见 §10） |
| `--lang en\|zh` | 输出语言；缺省按 `NETPATH_LANG` → `LANG`/`LC_ALL` → 英文兜底（见 §4.1） |
| `--version` | 版本号 |

### Target 归一化

| 输入 | Host | Port | Scheme |
| --- | --- | --- | --- |
| `api.anthropic.com` | api.anthropic.com | 443 | https |
| `github.com:22` | github.com | 22 | tcp |
| `https://api.openai.com/v1` | api.openai.com | 443 | https |
| `http://example.com` | example.com | 80 | http |
| `198.18.0.152` | 198.18.0.152 | 443 | https（IsIP=true，跳过 DNS） |
| `[2001:db8::1]:443` | 2001:db8::1 | 443 | https |

端口是否为 TLS 由 `tlsPorts = {443, 8443, 9443, 4443, 4433, 853, 993, 995, 465}` 推断，
可用 `--tls` / `--no-tls` 强制覆盖。

### 4.1 语言选择（`internal/i18n`）

`internal/i18n` 是一个纯标准库的双语目录（`en` / `zh`），不引入任何第三方 i18n
框架，也不做运行时反射查表以外的魔法。语言按下面的优先级解析，**第一个能识别的
取值生效**：

1. `--lang en|zh`（显式指定，最高优先级）
2. `NETPATH_LANG`（`en` / `zh`，也接受 `zh-CN`、`en_US` 这类带区域的写法）
3. 系统 `LC_ALL`，其次 `LANG`
4. 兜底：英文

任何无法识别的取值都回落到英文，不会报错也不会输出半中半英的文本。
`--json` 输出的字段名与 `code` 全部是语言无关的 ASCII 标识符，只有
`title` / `detail` / `action` 会跟随语言——这样下游 Agent 可以按 `code` 编程，
不必解析自然语言。

---

## 5. 平台抽象接口（`internal/platform`）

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

### 5.1 macOS（`collector_darwin.go`）

| 能力 | 命令 | 解析器 | 备注 |
| --- | --- | --- | --- |
| DNS 解析链 | `scutil --dns` | `darwinparse.ParseScutilDNS` | 区分全局 resolver 与 `for scoped queries` 段；解析 `if_index : 12 (en0)` |
| 系统代理 | `scutil --proxy` | `darwinparse.ParseScutilProxy` | |
| 路由命中 | `route -n get <ip>` | `darwinparse.ParseRouteGet` | `gateway` 可能缺失（on-link）；MTU 取自末尾统计行 |
| 路由表 | `netstat -rn -f inet` | `darwinparse.ParseNetstatRoutes` | BSD classful 缩写：`1` = `1.0.0.0/8` |
| 网卡 | `ifconfig [-a\|<iface>]` | `darwinparse.ParseIfconfig` | hex netmask → prefix；剥离 `%utun8` scope |
| 系统解析 | `dscacheutil -q host -a name <h>` | `darwinparse.ParseDscacheutilHost` | 走 mDNSResponder，与普通应用一致；失败回退 `net.LookupIP` |
| 进程扫描 | `ps -Ao pid,ppid,user,comm,args` | `netparse.ParsePS` | 识别 mihomo/clash/surge/sing-box/tailscale/wireguard/openvpn/anyconnect/shadowrocket/xray/v2ray/zerotier/warp/抓包工具 |
| 监听端口 | `lsof -nP -iTCP -sTCP:LISTEN` | `netparse.ParseLsofListeners` | |
| 进程套接字 | `lsof -Pan -p <pid> -i` | `netparse.ParseLsofSockets` | **必须按 PID 二次过滤**：非 root 执行 `lsof -p <root-pid>` 时 macOS 会静默回退为「打印所有可见套接字」，工具会识别这种情况并报错而不是给出错误答案 |
| 网络服务 | `networksetup -listallnetworkservices` | `darwinparse.ParseNetworkServices` | 能看到没有进程痕迹的 VPN（`Tailscale`、`Shadowrocket`） |

**utun 归属推断**（macOS 没有可靠的 owner 字段，采用多信号融合）：

1. 接口地址落在 `198.18.0.0/15` 或 `240.0.0.0/4` → `tun-fakeip`
2. 接口地址落在 `100.64.0.0/10` 或含 `fd7a:115c:a1e0::/48` → `tailscale`
3. 结合 `ps` 进程列表 + `networksetup` 服务名做交叉验证
4. 多个候选时优先选 core 进程（命令行含 `-f <config>` 或路径含 `cores/`）
5. 输出 `confidence`：唯一候选 → `high`；多候选 → `medium`；无候选 → `low`

### 5.2 Linux（`collector_linux.go`）

| 能力 | 来源 | 解析器 |
| --- | --- | --- |
| DNS 解析链 | `resolvectl status`（优先）→ `/etc/resolv.conf` | `linuxparse.ParseResolvectl` / `ParseResolvConf` |
| 路由命中 | `ip -j route get <ip>`（回退文本形式） | `linuxparse.ParseIPRouteGet` |
| 策略路由 | `ip rule list` | `linuxparse.ParseIPRule` + `NonDefaultRules` |
| 路由表 | `ip route show table all` | 直接归一化 |
| 网卡 | `/sys/class/net/<name>/{operstate,type,mtu,address,wireguard}` + `net.Interface` | `linuxparse.ClassifySysfsIface` |
| 进程套接字 | `ss -tunp`（回退 `/proc/<pid>/fd` + `/proc/net/{tcp,tcp6,udp,udp6}` inode 匹配） | `linuxparse.ParseSS` |
| 进程扫描 | `ps -Ao pid,ppid,user,comm,args` | `netparse.ParsePS` |
| TUN 归属 | 指向 `/dev/net/tun` 的描述符对应的 `/proc/<pid>/fdinfo/<fd>`，匹配 `iff:` 行 | `linuxparse.ParseFdinfoIff` |

网卡类型区分：`tun`/`tap`/`tailscale0`/`wg0`（含 `wireguard` sysfs 目录）/`veth`/`docker0`/`cni0`/`virbr*`/`zt*`/物理口。
`/proc/net/*` 的 hex 地址按 little-endian word 解码。

**只要内核能回答，TUN 归属就是事实而不是猜测。**
`linuxCollector.TUNHolders` 扫描 `/proc/<pid>/fd`，只保留链接目标是 TUN 字符设备的
描述符，读它们的 `fdinfo`，返回 `iff:` 行命中出口网卡的全部进程。
`cli.pickTUNHolder` 把结果交给 `diagnose.AttributeInterfaceWithHolder`，
后者以 `confidence: high`、`evidence: proc-fdinfo` 报告持有进程，并在依据里写明
读的是哪个文件。整个扫描只读、按 PID 排序、带超时、且永不报错：属于别的用户
（或被容器隐藏）的进程只是不会被报告，此时报告回落到 §5.1 的启发式并标
`evidence: heuristic`，与 v0.1.1 完全一致。

`ip rule` 的结果由 `cli.collectIPRules` 写进 `Report.IPRules`（`model.IPRule`），
规则引擎据此产出 `POLICY_ROUTING`（见 §8）。Linux 主机自带的三条规则
（`local` / `main` / `default`，优先级 0 / 32766 / 32767）被 `stockIPRule` 视为
背景噪声，只有其余条目才会被解释——Tailscale 用自己的表（52），Clash/mihomo 用
fwmark → TUN 表。策略路由是判断「哪个客户端抢走了流量」的最强信号之一。

### 5.3 其它平台（`collector_other.go`）

返回 `unsupported` 采集器：所有 OS 查询返回明确错误，但 `internal/probe` 的
DNS / TCP / TLS / HTTP / WS / SSE 探测照常工作，用户仍能得到应用层结论。

---

## 6. 分层探针（`internal/probe`）

### 6.1 DNS 三路解析

| 路径 | 实现 | 作用 |
| --- | --- | --- |
| `system` | 平台 `SystemResolve` | 「普通应用看到什么」 |
| `udp:<ns>` | 自带 DNS 报文 + 裸 UDP:53 | 判断劫持在 resolver 配置还是在网络路径（fake-ip TUN 会透明拦截 UDP 53） |
| `doh:<name>` | RFC 8484，`net/http` + 固定拨号 IP | **可信参考**：TLS 校验过，fake-ip TUN 无法伪造（除非装了 MITM CA） |

DoH 传输层把 `DialContext` 钉死到字面 IP（`1.1.1.1` / `8.8.8.8` / `9.9.9.9`），
并用 `ServerName` 校验证书——否则在 fake-ip 环境下解析 DoH 域名本身就会拿到假地址，参考答案失去意义。

**劫持判定**（`detectHijack`）：

- 系统解析落在 fake-IP 段 → `DNS_FAKEIP`
- 系统解析是 fake-IP 且 DoH 参考是公网地址 → `DNS_HIJACKED`（critical）
- 全部上游 nameserver 的裸 UDP 查询都返回 fake-IP → `DNS_UDP_INTERCEPTED`（劫持发生在网络层）
- 系统与 DoH 都是公网但不同 → 仅提示（CDN 就近调度差异），不算劫持

**Fake-IP 段**（`netparse.builtinFakeIPRanges`）：IPv4 `198.18.0.0/15`、
`198.18.0.0/16`、`240.0.0.0/4`、`192.0.0.0/24`；IPv6 `fc00::/18`（mihomo 默认）
与 `fdfe:dcba:9876::/96`（sing-box 默认）。缺了 IPv6 这两条，双栈 TUN 的应答
看起来就像一个真实公网 IPv6 地址，所有 fake-ip 规则都会静默失效。
`--fakeip-range` 可在运行时追加自定义段（`netparse.AddFakeIPRange`）。

**双栈分裂**（`DNS_DUALSTACK_SPLIT`）：A 记录是 fake-IP 而 AAAA 记录是真实公网
地址时，优先 IPv6 的客户端会完全绕过代理 TUN 直连，表现为超时、被阻断或出口 IP
与预期不符。这条判定独立于劫持判定，因为两者同时成立时排障方向并不相同。

### 6.2 TCP

- 直连：`net.Dialer` + 超时，记录耗时 / 本地地址 / 远端地址
- 经代理：自实现 **HTTP CONNECT**（含 `Proxy-Authorization: Basic`，`407` 会被明确
  识别为需要凭据）与 **SOCKS5**（greeting 阶段同时提供「无认证」与 RFC 1929
  用户名/密码两种方法，按服务端选择）握手，因此「直连 vs 环境变量代理」是可实测
  对比的两条真实链路
- `LocalAgent`：远端是 fake-IP → 明确标注「SYN 由本机 TUN 应答，真实远端未验证」
- **内核数据（Linux）**：关闭套接字前，`tcpinfo_linux.go` 用 `getsockopt` 读
  `TCP_INFO`，记录 `rtt_ms`（来自 `tcpi_rtt`，微秒）与 `retransmits`
  （来自 `tcpi_total_retrans`）。结构体按字节偏移解析——68 与 100——而不是通过
  Go 结构体，因此 amd64 与 arm64 上都不会被编译器填充挪位；这两个偏移位于
  `struct tcp_info` 中从未变动的前缀里。`rtt_scope` 说明这些数字是相对谁量的：
  直连为 `target`，经环境变量代理为 `proxy`，因此经代理的探测绝不会被读成到
  目标的 RTT。平台无法回答（macOS 没有对应的标准库调用）或内核尚无 RTT 样本时，
  字段整体省略而不是填 0；实测为 0 的重传是真实值，会保留。

### 6.3 应用层首包（Banner）

对 `{21,22,23,25,110,143,465,587,993,995,3306,5432,6379,27017}` 这类「服务端先发言」的端口，
TCP 之后读首包。**TCP 成功但无任何应用层数据 = `L7_SWALLOWED`**，
这正是 `github.com:22` 被 fake-ip TUN 吞掉的判定依据。

### 6.4 TLS

- `tls.Client` + ALPN `["h2","http/1.1"]`
- 记录版本 / 密码套件 / ALPN / 证书链长度 / Subject / Issuer / NotAfter
- 手工 `x509.Verify`（`InsecureSkipVerify` + 显式 Verify），以便报告**具体失败原因**
- **MITM 判定**：Issuer/Subject 命中 `mitmproxy` / `Charles` / `Fiddler` / `Proxyman` /
  `Zscaler` / `Netskope` / `Palo Alto` / `Fortinet` / `Sophos` / `深信服` / `奇安信` … 等特征串，
  或证书自签名，或 `UnknownAuthorityError`

### 6.5 HTTP/1.1 & HTTP/2

- `h1-direct`（强制 `NextProtos=["http/1.1"]`）
- `h2-direct`（`ForceAttemptHTTP2`），用 `resp.Proto` 确认是否真的协商到 h2
- `h1-envproxy`（仅当环境变量代理存在），用于对比直连与代理的差异
- 401/403 判为 **链路正常、缺鉴权**（`HTTP_AUTH_REQUIRED`，severity=ok），避免把鉴权问题误报成网络问题

### 6.6 WebSocket Upgrade

自实现 RFC 6455 握手（避免引入 `gorilla/websocket`）：

- 发送 `Upgrade` / `Connection` / `Sec-WebSocket-Key` / `Sec-WebSocket-Version: 13`
- 校验 `101` + `Sec-WebSocket-Accept == base64(sha1(key + GUID))`
- 升级后 1.5s 内尝试读一帧
- **ALPN 只报 `http/1.1`**：RFC 6455 升级走 HTTP/1.1，报 h2 会导致服务器用 HTTP/2 应答而我们发 HTTP/1.1 请求（该缺陷由单测 `TestProbeWS` 捕获并修复）

非 101 且状态为 401/403/404/426 → `WS_NOT_OFFERED`（链路通，只是该路径没有 WS）。

### 6.7 SSE 流式保活

`Accept: text/event-stream` 发 GET，检查：

- 状态码与 `Content-Type`
- 在 `--sse-hold`（默认 2s）窗口内收到的 `data:` / `event:` 行数量
- 首事件延迟、流是否保持打开

4xx → `SSE_NOT_OFFERED`（链路已打通）；200 但不是 event-stream 或无事件 → `SSE_FAIL`。
用于定位 IDE Agent / MCP 长连接被代理缓冲或截断的问题。

### 6.8 编排层的两个关键决策（`internal/cli`）

**代理端口必须被证明是活的。** 非 root 执行的 `lsof` 看不到 root 拥有的监听者
（Surge、Clash Verge 的 Service Mode 都是这种形态），所以「lsof 里没有监听进程」
绝不能单独作为「代理已死」的依据。`probeProxyReachability` 会对每个已配置的环境
变量代理端点做一次真实 TCP 连接，超时固定为 `proxyReachTimeout = 300ms`——它只
回答「这个回环端口上有没有东西在听」，活着的端口会在一毫秒内应答。探测结果以
`map[port]bool` 传给规则引擎：

- 有可见监听者 → 正常；
- 无可见监听者但 TCP 探活成功 → `ENV_PROXY_ROOT_LISTENER`（info，无需处理）；
- 无可见监听者且探活失败 → `ENV_PROXY_DEAD`（critical）。

在纯代理出网的环境里，`--pid` / `--proc` 模式同样会跑这一步，否则同一个 root 监听者
在进程模式里仍会被误报成死代理。

**直连已死时，后续直连探测必须短路。** 一旦直连 TCP 握手失败，后面所有同样走直连
的探测（banner、TLS、HTTP/1.1、HTTP/2）都只会各烧一个完整 `--timeout`
（默认 8s，合计 24s）去等一条已知不通的路。编排层把这些探测标记为
`SkippedReason` 并直接跳过，同时：

- 若环境变量代理链路是通的（代理隧道 + 经代理的 TLS/HTTP 成功），直连失败会产出
  `TCP_DIRECT_BLOCKED_PROXY_OK`（info）而不是 `TCP_FAIL`（critical）——纯代理出网
  本来就是这个形态，不该报警；
- 若直连不通而代理可用，TLS 会改走代理再试一次（`TLSViaProxy`），好让证书与 MITM
  画面仍然可得；
- 若两者都不通，才会落到 `TCP_FAIL` / `TLS_FAIL` / `HTTP_FAIL`。

---

## 7. 内核观测：可选的 eBPF 辅助程序

使用说明、开销与已测试环境见 [ebpf.zh-CN.md](ebpf.zh-CN.md)。

```
netpath-doctor（你的用户）                  netpath-doctor-ebpf（CAP_BPF、CAP_PERFMON）
  │  启动：-mode probe | watch                │
  ├──────────────────────────────────────────►│ 检查环境、加载、挂载
  │◄── ready {features} ──────────────────────┤
  │  TCP 探针 / --watch 窗口                  │ 内核 ──ring buffer──► 事件
  │◄── event … ───────────────────────────────┤
  ├── 关闭 stdin ────────────────────────────►│ 卸载挂载点、取完缓冲区、统计丢失
  │◄── summary {lost} ────────────────────────┤ 退出：内核回收全部对象
```

**为什么是第二个程序。** 直接引入 `cilium/ebpf` 会让所有用户失去零依赖；而让整个工具带
特权运行，会诊断错环境：`sudo` 会丢掉代理变量，按用户生效的路由规则也不再匹配。拆开后
探针仍以普通用户运行，主模块的 `require` 保持为空。编译产物已提交，构建不需要 clang 与
内核头文件。

**协议**（`internal/ktrace`）：每行一个 JSON 对象，带版本号，两边引用同一份定义。收到
`ready` 之后探针才开始。

**挂载点**，全部为 `tp_btf`：

| tracepoint | 用途 | 目标模式 | `--watch` |
| --- | --- | --- | --- |
| `inet_sock_set_state` | 归属进程、结局、时长、重传数、套接字错误 | 是 | 是 |
| `net_dev_start_xmit` | SYN 从哪张网卡发出 | 是 | 从不 |
| `netif_receive_skb` | 回应从哪张网卡进来 | 是 | 从不 |
| `kfree_skb` | 本机丢弃的数据包及原因 | 是 | 从不 |

后三个可能对每个包触发，因此只在 TCP 探针运行期间存在，TLS 与 HTTP 开始前就已卸载。
重传数与套接字错误在关闭时读取，不需要更多挂载点。

容易出错的细节：

- 只有 `CLOSE → SYN_SENT` 时才能确定归属进程，因为它发生在 `connect()` 内；之后的状态
  变化可能在中断上下文里触发。此时源端口仍是 0，到 `CLOSE` 时又变回 0。
- 内核会立即复用套接字内存。程序按连接编号，并在关闭时删除关联；内核地址从不离开内核。
  之后的每次状态变化都会比对套接字的对端与打开时是否一致，因此没看到结束的条目不会
  接管另一条连接。
- 只有被跟踪进程打开的套接字才会登记，数据包也只与登记过的连接匹配，不会上报他人的流量。
  每次新建连接时都会再次核对进程的四种 UID；进程已退出、PID 被复用或凭据改变后不再跟随。
- 两条连接使用相同地址时（不同设备、路由域或命名空间）不再归因：索引保持“两条连接声明
  同一地址”的状态，第三个占用者不会重新取得，两条流都标记 `ambiguous`。这个状态不依赖某
  一个条目留在原处：被声明过两次的地址记录在一张只写不删的表里，索引条目的每次改动都是
  对元素本身的比较并交换。map 的更新会替换元素、删除会按 key 重新查找当前记录，因此“先
  比较再按 key 删除”可能删掉另一颗 CPU 期间写入的内容；删除前先声明该元素，只有声明它的
  CPU 才能删除。标记先写入，之后才通知双方；回包与丢包路径在上报前会再读一次条目。歧义流
  不产生任何结论：“没看到”不算，为它记录的回包、RST 与丢包也不算。
- 每个条目都绑定到套接字的身份、命名空间、属主和两端地址，状态、发包与丢包路径都会核对；
  套接字内存被另一条连接复用时条目立即作废。进程则绑定到其组长的启动时间。
- 地址索引的条目也记着它的套接字，回包与丢包在归因前同样核对：连接已不存在或套接字已
  换人的条目会被丢弃，不做任何归因。登记输给另一颗 CPU、或索引已满，与出现第二个占用者
  一样按歧义处理。
- 连接表条目分两步删除（先声明、再确定），因为删除会按 key 重新查找当前记录。同一套接字上
  新启动的连接在元素上接管已声明的条目，但不能接管已确定的条目，因此旧的删除不会删掉新连接
  的条目。无法被跟随的连接计入一次丢失事件，报告因此不会从“缺失”得出结论。
- 被声明过两次的地址的记录表一旦写满，歧义就无法被记住，此后没有连接能独占地址，每条新连接
  都被标记并计入丢失。
- 只有身份并不能证明连接还在：已关闭的套接字仍保留它的 cookie、地址与属主，而且对象可以
  比连接活得更久——内核先把它从哈希表摘下，再更新状态，最后才释放。因此归因还要求套接字
  不处于 `CLOSE` 状态、且仍挂在它的文件上；读取成功只证明内存可读。状态挂载点不受此限，
  因为正是它上报连接的结束。
- 读取不会越过数据包的线性部分（`len - data_len`）；不在线性区内的首部计为读不了。
- 读不了的数据包（非首片分片、超过 4 层 IPv6 扩展头）会被计数；计数大于 0 时，与丢失事件
  一样，“没看到”不能作为证据。
- 丢包原因的数值随内核版本变化，因此名称取自当前内核的 BTF。
- 可行性实验中，逐事件唤醒读取端最多让短连接吞吐下降 55%。现在积累到 64 KiB 才唤醒，
  读取端另外每 50 ms 轮询一次。
- 探针套接字用 `SO_COOKIE` 识别，而不是地址与端口，因为透明代理可能改写后者。

**规则。** 内核证据解释探针结果，不推翻它。能否使用“没看到”由 `ktrace.CanProveAbsence`
统一判断：没有丢失事件、正常结束，且该结论依赖的挂载点全部生效。

| Code | 条件 | 级别 |
| --- | --- | --- |
| `KTRACE_LOCAL_DROP` | 数据包被本机丢弃，且原因在 `dropHints` 中 | critical |
| `KTRACE_SYN_NO_REPLY` | 已发出 SYN、无回应、无丢包，且“没看到”可作为证据 | warn |
| `KTRACE_RST_RECEIVED` | 握手被 RST 终止 | warn |
| `KTRACE_TUN_HANDLED` | SYN 与 SYN-ACK 经过同一 TUN；目标为 fake-IP 时并入 `TCP_ANSWERED_LOCALLY` | info |
| `KTRACE_ROUTE_MISMATCH` | 实际网卡与 `ip route get` 的预测不同 | warn |
| `KTRACE_DST_REWRITTEN` | 套接字或数据包的目标与拨号目标不同 | info |
| `KTRACE_UNAVAILABLE` | 无法观测 | info |

探针最终成功，或环境变量代理可用时，前三项降为 info。

**降级。** `kernel_trace.status` 为 `ok`、`partial` 或 `unavailable`，并附 `reason_code`。
任何原因都不影响退出码与其他结果：

- 非 Linux、没有辅助程序、版本不符、权限不足、无 BTF、lockdown、容器内：`unavailable`。
  这些条件在加载之前检查，因为加载失败时的报错会误导人；
- 缺少某个挂载点：`partial`，只停用依赖它的规则；
- 崩溃或卡住：`partial`，已看到的照常展示，但“没看到”不作为证据。

**信任边界。** 辅助程序可能带文件权能，因此不接受过滤条件、目标文件或输出路径；它核对
进程属主与真实用户是否一致，内核程序里还会再核对一次；并拒绝向终端输出。反过来，
netpath-doctor 从不搜索 `PATH`，不传递环境变量，以 root 运行时只启动除 root 外无人能
替换的文件。

---

## 8. 规则引擎（`internal/diagnose`）

纯函数：`Analyze(Input{Report, Attribution, RouteTable, ...}) → ([]Finding, verdict)`。

Finding 结构：`Severity`（critical/warn/info/ok）+ `Code` + `Layer` + `Title` + `Detail` + `Action`。
输出按 severity 稳定排序，并生成一句话 `Verdict`。

| Layer | Code | 触发条件 |
| --- | --- | --- |
| env | `ENV_PROXY_SET` / `ENV_PROXY_NONE` | 环境变量代理是否存在 |
| env | `ENV_PROXY_ROOT_LISTENER` | 无可见监听者但 TCP 探活成功（info，见 §6.8） |
| env | `ENV_PROXY_DEAD` | 代理指向的本地端口既无监听者、探活也失败（critical） |
| env | `ENV_PROXY_FAKEIP` | 代理地址本身是 fake-IP（critical） |
| env | `ENV_PROXY_NO_LOCALHOST_BYPASS` | `NO_PROXY` 未覆盖 localhost |
| env | `ENV_AND_SYSTEM_PROXY` | 系统代理与环境变量代理同时生效 |
| agents | `AGENTS_RUNNING` | 列出识别到的接管进程 |
| agents | `MULTI_AGENT` | ≥2 类接管进程同时在线 |
| route | `EGRESS_OWNER` | 出口网卡归属（daemon + pid + confidence + 依据） |
| route | `ROUTE_CATCHALL_TUN` | 存在把公网地址空间指向隧道的聚合/默认路由 |
| route | `ROUTE_GATEWAY_FAKEIP` | 下一跳网关在 fake-IP 段 |
| route | `ROUTE_QUERY_FAILED` | 路由查询失败 |
| route | `PORT_NONHTTP_ON_TUN` | 非 HTTP 端口正经由 fake-IP TUN（**主动预警**） |
| route | `POLICY_ROUTING` | Linux 上存在非默认 `ip rule`（见 §5.2） |
| dns | `DNS_FAKEIP` / `DNS_HIJACKED` / `DNS_UDP_INTERCEPTED` / `DNS_DUALSTACK_SPLIT` / `DNS_NO_REFERENCE` / `DNS_SKIPPED` | 见 §6.1 |
| tcp | `TCP_FAIL` / `TCP_ANSWERED_LOCALLY` / `TCP_VIA_ENV_PROXY` / `TCP_DIRECT_BLOCKED_PROXY_OK` | 见 §6.2、§6.8 |
| l7 | `L7_SWALLOWED` / `L7_BANNER_OK` / `L7_BANNER_FAIL` / `L7_BANNER_SKIPPED` | 见 §6.3 |
| tls | `TLS_OK` / `TLS_UNVERIFIED` / `TLS_MITM` / `TLS_FAIL` / `TLS_SKIPPED` / `TLS_DIRECT_BLOCKED_PROXY_OK` / `TLS_VIA_PROXY_FAIL` | 见 §6.4、§6.8 |
| http | `HTTP_OK` / `HTTP_AUTH_REQUIRED` / `HTTP_4XX` / `HTTP_5XX` / `HTTP_FAIL` / `HTTP_SKIPPED` / `HTTP_DIRECT_BLOCKED_PROXY_OK` | 见 §6.5、§6.8 |
| ws | `WS_OK` / `WS_NOT_OFFERED` / `WS_FAIL` | 见 §6.6 |
| sse | `SSE_OK` / `SSE_NOT_OFFERED` / `SSE_FAIL` | 见 §6.7 |
| ktrace | `KTRACE_LOCAL_DROP` / `KTRACE_SYN_NO_REPLY` / `KTRACE_RST_RECEIVED` / `KTRACE_TUN_HANDLED` / `KTRACE_ROUTE_MISMATCH` / `KTRACE_DST_REWRITTEN` / `KTRACE_UNAVAILABLE` | 仅 `--ebpf`，见 §7 |
| process | `PROC_TRAFFIC_FAKEIP` / `PROC_TRAFFIC_TAILSCALE` / `PROC_SPLIT_PATH` / `PROC_NO_SOCKETS` / `PROC_INSPECT_FAILED` | `--pid` / `--proc` 模式；加 `--watch` 时，前三项同时统计窗口内的连接 |
| process | `PROC_CONN_FAILURES` | 加 `--watch`：未能建立的连接，按目标汇总 |

### 路由语义（`netparse.IsTunnelHijackRoute`）

一条路由表项算「隧道劫持」当且仅当：

1. 前缀长度 ≤ 12（代理客户端用 `/1`…`/12` 阶梯抢默认路由，而不是改 default）
2. 该网段**不完全落在**保留块内（`0/8`、`10/8`、`100.64/10`、`127/8`、`169.254/16`、
   `172.16/12`、`192.0.0/24`、`192.168/16`、`198.18/15`、`224/4`、`240/4`、`255.255.255.255/32`）
   —— 这条规则把 `127`、`100.64/10`、`192.168.0` 正确排除
3. 出接口是隧道设备（`utun*`/`tun*`/`tap*`/`ppp*`/`tailscale*`/`wg*`/`zt*`…），
   或网关是 fake-IP / CGNAT 地址

BSD `netstat` 的 classful 缩写（`1` 表示 `1.0.0.0/8`、`128.0` 表示 `128.0.0.0`）
由 `netparse.ParseBSDNetwork` 手工展开——`net.ParseIP("1")` 会失败，
而这恰好是 mihomo 阶梯里最关键的那几条。

### 网卡归属（`diagnose.AttributeInterface`）

见 §5.1。输出 `Attribution{Owner, Kind, PID, Confidence, Basis, Evidence}`，
`Basis` 会把「网卡名 + kind + 地址 + 网关 + 系统网络服务」这些证据原样打印出来，
便于人工复核；`Evidence` 说明这份证据是启发式还是内核本身给的
（`heuristic` / `proc-fdinfo`，见 §5.2）。`AttributeInterface` 是纯启发式形式，
`AttributeInterfaceWithHolder` 额外接受可选的 `TUNHolder`。

---

## 9. 渲染（`internal/render`）

### 终端拓扑图

按链路顺序输出 13 个 section，section 之间用 `│` 连接，每条 item 带 `✓` / `✗` / `⚠` / `•` 标记：

```
[1]  进程 / Process
[2]  环境变量代理 / Env Proxy
[3]  系统代理 / System Proxy
[4]  接管进程 / Agents
[5]  DNS 解析链 / DNS
[6]  路由命中 / Route
[7]  出口网卡 / Interface
[8]  TCP 三次握手 / TCP
[9]  应用层首包 / Banner
[10] TLS 握手 / TLS
[11] HTTP/1.1 & HTTP/2
[12] WebSocket Upgrade
[13] SSE 流式保活

诊断结论（按 severity 排序）
总结
```

进程模式（`--pid` / `--proc`）只输出 [1]–[4]：没有目标可追踪，
再画十一个空 section 只会淹没套接字列表。

加上 `--ebpf` 时，在 [8] TCP 之后（进程模式在 [4] 之后）多出一节「内核观测（eBPF）」；
不加时输出不变。

颜色：critical=红、warn=黄、ok=绿、dim=灰；`--no-color` 或非 TTY 时自动关闭。

文案跟随 §4.1 的语言选择；section 标题与 finding 的 `title` / `detail` / `action`
会随语言变化，`code` 与所有结构化字段不会。

### JSON

`--json` 输出完整 `Report` + `attribution` 块，字段全部带 `json` tag，可直接喂给 CI / 其它 agent。

---

## 10. 隐私与安全

- **默认全程只读**：不写任何配置、不改路由、不改代理、不重启进程。显式传 `--ebpf`
  时，会临时加载仅用于观测的 eBPF 程序；它不丢弃、不改写、不重定向流量，辅助程序退出
  后由内核自动卸载（见 §7）。
- **不打印密钥**：`--json` 里不含任何 API Key、订阅链接或配置文件内容；
  进程命令行只截取 `ps` 原始输出中的 `comm`/`args`（可能包含配置文件路径，但不含内容）。
- **探测目标可预期**：只对用户指定的目标做 TCP/TLS/HTTP/WS/SSE 探测；
  DoH 只连固定的三家公共解析器（`1.1.1.1` / `8.8.8.8` / `9.9.9.9`），可用 `--no-doh` 关闭。
- 外部命令全部带超时（默认 5s），任何挂起都不会卡住整份报告。

### 10.1 双层脱敏（`internal/redact`）

脱敏发生在**所有探测结束之后、渲染之前**，因此探针真正用来拨号的那份凭据不受
影响，报告里也不会留下它们。

**第一层 —— 凭据抹除（常驻，无法关闭）。** 用 `reflect` 遍历整份 `Report` 的每个
字符串字段，并单独处理 `Agents[].Args`：

- URL 的 userinfo → `***`（或 `***:***`）
- 敏感 Query 参数（`token` / `access_token` / `api_key` / `secret` / `password` /
  `auth` / `sig` / `signature` 及其复合写法）→ `***`
- 进程参数里形如 `--token xxx` / `--api-key=xxx` 的凭据值 → `***`

**第二层 —— 分享安全（`--redact` / `--share`）。** 在第一层之上再做：

- MAC 地址 → `<redacted-mac>`；家目录 `/Users/<name>`、`/home/<name>` → `~`
- 操作系统用户名 → `<redacted-user>`（`root`/`nobody`/`www-data` 等系统账号除外）
- 主机名 → `<internal-domain#N>`，**默认视为私有**：只有公共目标、常见公共服务与
  标准 mDNS 区域保留。目标若是裸主机名、内网名或由 split-DNS 解析，同样视为私有。
  按域名标签边界匹配，不做子串替换
- 本机主机名，以及 `Via` / `X-Cache` 里的代理节点名 → `<redacted-host>`
- IP 地址按类别替换成**报告内稳定编号**的占位符：RFC 1918 → `<lan-ip#N>`，
  RFC 6598 与 Tailscale IPv6 段 → `<cgnat-ip#N>`，其余公网地址 → `<pub-ip#N>`

所有字符串字段默认都会脱敏，例外只有 `machineFields` 列出的枚举类字段（`code`、
`severity`、`kind`……）：它们供程序匹配，且从不包含本机数据。
`TestShareNoFieldLeaks` 会往其余每个字段填入私有值并检查两种输出，因此新增字段
不会悄悄漏掉脱敏。

第二层刻意保留了排障语义：回环、未指定地址、**fake-IP 段**（含用户用
`--fakeip-range` 追加的段）与公共解析器地址原样输出——它们是本机合成出来的证据，
不标识任何人，却正是多数结论的核心；其余地址则换成同一份报告内一致的编号，
所以「DNS 说 X、到 X 的路由走 Y」在脱敏后仍然读得通。

出口网卡归属（`Attribution.Owner` / `Basis`）不在 `Report` 里，但会被渲染在同一屏
上，因此通过 `Redactor.AddValue` 注册到同一个 `Redactor`，保证编号与报告一致。

---

## 11. 测试策略

| 层 | 手段 |
| --- | --- |
| 解析器 | 表驱动单测，fixture 格式参照真机 `scutil` / `route` / `ifconfig` / `netstat` / `lsof` / `ps` / `ip` / `ss` / `resolvectl` 输出，标识信息均为虚构 |
| DNS 报文 | 自建 response 构造器覆盖 A / AAAA / CNAME / 名字压缩 / 压缩环 / 截断 / 各 RCODE |
| 探针 | 本地 `net.Listen` + `httptest`（含自签 TLS、HTTP/2、WS echo、SSE 流）做端到端验证；含「TCP 应答后沉默」的吞连接复现 |
| 规则引擎 | 逐条规则的 severity / code 断言 + `Analyze` 排序与 verdict |
| 渲染 | 断言关键 section / 标记 / 无 ANSI（`--no-color`）/ JSON 可反序列化 |
| 脱敏 | 表驱动单测：URL userinfo、敏感 Query、凭据参数、MAC / 家目录 / 用户名 / 内网域名、IP 分类与编号稳定性、fake-IP 与公共解析器地址必须原样保留 |
| 双语 | 目录完整性（`en` / `zh` 键集合一致）、语言解析优先级、未知取值回落英文 |
| 采集器 | 真机冒烟：所有方法必须在超时内返回；`ProcessSockets` 绝不能返回别的进程的套接字 |
| Linux 信号 | `fdinfo` 扫描用伪造的 procfs 树做单测；另有无需改动 CI workflow 的实机验证：在 GitHub Actions 上（或显式设置 `NETPATH_DOCTOR_LIVE=1`）由非特权驱动进程通过免密 sudo 拉起特权辅助进程，后者必须把「由已知子进程持有的 TUN」判为 `high` / `proc-fdinfo`；驱动进程自己再去扫描一张 root 持有的 TUN，必须降级为启发式。真实 `--redact` 报告（文本与 JSON）不得包含运行器的主机名、用户名与地址 |
| 内核观测 | 协议、规则、降级（用假辅助程序覆盖每种原因）与脱敏可在任意平台运行；目标文件重新编译比对，并检查程序类型与内核函数白名单；程序本身会对着假内核编译，并跑过决定归因的时序——已关闭但仍可读的套接字、读不了的套接字内存、歧义发布期间的读取、在删除条目的 helper 内部发布歧义、条目被删除期间新拥有者登记、同一套接字上的新连接在删除确定之前与之后启动、被声明两次的地址记录表写满（`ebpf/bpf/stub`，由 `go test ./bpf/` 运行）；真实程序在网络命名空间中运行，覆盖托管运行器以及 6.1 与稳定版内核的虚拟机，含 amd64 与 arm64（`ebpf/integration`） |
| 跨平台 | `GOOS=linux GOARCH=amd64|arm64`、`GOOS=darwin GOARCH=arm64|amd64`、`GOOS=windows` 均 `go build ./...` 零错误；`go test -race ./...` 全绿 |

---

## 12. 已知限制

- 裸 UDP DNS 只做 A/AAAA，不做 TCP 回退（`TC` 位）与 DNSSEC 校验
- DoH 只支持 GET（RFC 8484），不支持 POST
- Linux 的 `resolvectl` 解析未覆盖 `DNSOverTLS` / `DNSSEC` 的全部字段
- macOS `lsof` 看不到 root 进程的监听端口，因此 `ENV_PROXY_DEAD` 依赖可见监听者 + TCP 探活结果共同判断（见 §6.8）
- 网卡归属在 macOS 上是启发式推断；在 Linux 上，只要能读到 `/proc/<pid>/fdinfo`
  就是内核级事实，读不到（无权查看的进程）时回落到启发式（见 §5.2）
- `rtt_ms` / `retransmits` 仅 Linux 可用：macOS 没有可通过标准库读取的每套接字
  RTT，这两个字段在该平台直接省略
- 脱敏的第二层是伪匿名而非匿名：同一份报告内编号稳定，跨报告不可关联，但报告里
  仍会暴露「有几个内网地址」「有几个公网地址」这类结构信息，以及产品名与证书组织名
