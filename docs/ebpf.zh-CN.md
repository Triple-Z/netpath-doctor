[English](ebpf.md) | 简体中文

# 用 eBPF 做内核观测（可选，仅 Linux）

普通探针能告诉你连接**失败了**。加上 `--ebpf` 后，报告还会给出内核对这条连接做了
什么：SYN 从哪张网卡发出、有没有回应、回应从哪张网卡进来、重传了几次，以及数据包
是不是被本机自己丢掉、原因是什么。

该功能默认关闭，放在单独的程序 `netpath-doctor-ebpf` 里。不加 `--ebpf` 时不会启动
它，报告与以前相同。

## 安装

从与 `netpath-doctor` **相同的 Release** 下载
`netpath-doctor-ebpf_<version>_linux_<arch>.tar.gz`，放到它旁边：

```sh
tar -xzf netpath-doctor-ebpf_<version>_linux_<arch>.tar.gz netpath-doctor-ebpf
sudo install -o root -g root -m 0755 netpath-doctor-ebpf /usr/local/bin/
```

`netpath-doctor` 只在自己所在的目录里查找，从不搜索 `PATH`；放在别处时用
`--ebpf-helper <路径>` 指定。从源码构建：`make build-ebpf`。

加载 eBPF 程序需要 `CAP_BPF` 与 `CAP_PERFMON`，有两种方式：

**只授权给辅助程序（推荐）。** 探针仍以你的身份运行，代理环境变量与路由规则都不变：

```sh
sudo setcap cap_bpf,cap_perfmon+ep /usr/local/bin/netpath-doctor-ebpf
sudo setcap -r /usr/local/bin/netpath-doctor-ebpf     # 撤销
```

若所在文件系统以 `nosuid` 挂载，该权能不会生效。

这是对系统的持久改动，所以 netpath-doctor 不会替你执行。之后本机上能执行该文件的
用户都可以使用它，但只能观测各自的进程。想限定给某个用户组：

```sh
sudo chown root:<用户组> /usr/local/bin/netpath-doctor-ebpf
sudo chmod 0750 /usr/local/bin/netpath-doctor-ebpf    # 之后需重新执行 setcap
```

**整体用 sudo 运行。** `sudo` 通常会丢掉 `HTTP_PROXY` 等变量，按用户生效的路由规则
也不再匹配，诊断到的可能是另一条链路。以 root 运行时，只会启动属主为 root 且他人
不可写的辅助程序。

## 使用

```sh
netpath-doctor --ebpf github.com:22                 # 为什么连不上？
netpath-doctor --ebpf --proc claude --watch 10s     # 这个进程在连什么？
```

`--watch` 观察运行中进程新发起的 TCP 连接，最长 60 秒，单次快照抓不到的短连接也包含
在内。

| 结论 | 含义 |
| --- | --- |
| `KTRACE_LOCAL_DROP` | 数据包被本机丢弃，附内核给出的原因（防火墙规则、反向路径过滤、流量控制……） |
| `KTRACE_SYN_NO_REPLY` | SYN 已交给网卡，但没有任何回应：问题在这张网卡之后 |
| `KTRACE_RST_RECEIVED` | 连接被拒绝，以及 RST 从哪张网卡进来 |
| `KTRACE_TUN_HANDLED` | 连接由 TUN 背后的程序处理。代理与普通 VPN 在这里看起来一样 |
| `KTRACE_ROUTE_MISMATCH` | SYN 实际走的网卡与 `ip route get` 的预测不同 |
| `KTRACE_DST_REWRITTEN` | 连接目标在本机被改写（NAT 重定向或 eBPF connect 钩子） |
| `PROC_CONN_FAILURES` | 被观察进程中未能建立的连接 |
| `KTRACE_UNAVAILABLE` | 无法观测，以及原因 |

内核证据用来解释探针结果，不会推翻它。“没有收到回应”这类结论，只有在没有丢失任何
事件、且观测完整时才会给出。

## 它对系统做了什么

- 临时加载只用于观测的程序（`tp_btf`），它们不能丢弃、改写或重定向流量。CI 会检查
  程序类型和它们调用的内核函数。
- 不做任何固定（pin）。无论辅助程序以何种方式结束，内核都会移除这些程序及其 map。
  两个程序各自的正常退出、Ctrl-C、SIGTERM、SIGKILL 都有测试。
- 逐包挂载点只在目标模式的 TCP 探针运行期间启用，通常远不到一秒，最长为两次超时。
  `--watch` 只使用套接字状态挂载点。
- 只上报 netpath-doctor 自身或你指定进程的连接，从不读取包内容与命令行。
- `--redact` 覆盖全部新字段。

## 开销

以下数字来自可行性实验的原型程序，挂载点与正式版相同。方法：两个网络命名空间用
veth 相连，取吞吐中位数相对“不观测”的变化，范围为 5 次 CI 运行。

| 负载 | 挂载点 | amd64 | arm64 | 每单位 CPU（amd64 / arm64） |
| --- | --- | --- | --- | --- |
| TCP 大流量 | 全部 | −0.4% ~ −4.7% | −2.9% ~ −3.6% | +2.8~6.5% / +1.7~4.2% |
| UDP 64 字节 | 全部 | −5.5% ~ −7.6% | −6.8% ~ −11.4% | +5.8~8.3% / +7.3~13.1% |
| 其他进程的短连接 | 全部 | −2.1% ~ −4.6% | −3.3% ~ −6.4% | +1.2~2.3% / +2.9~6.9% |
| 被观测的短连接 | 仅状态（`--watch`） | −5.9% ~ −7.1% | −8.3% ~ −9.2% | +8.0~15.6% / +11.0~14.6% |
| 被观测的短连接 | 全部 | −8.1% ~ −10.2% | −12.5% ~ −14.3% | +11.7~19.5% / +16.6~21.3% |

只启用状态挂载点时，TCP 大流量与 UDP 的变化都在噪声内（噪声多在 ±1%，最大 2.2%）。

这些数字的局限：veth 让每个包在同一台机器上同时经过发送和接收两个挂载点；没有测物理
网卡与多队列；测试强度远高于普通桌面使用；原型只上报两种丢包原因，正式版上报所有
表示丢包的原因。`ebpf/bench` 可用正式版程序重新测量。

正式版程序以相同方法测量，每种负载测一次，每次 10 轮：一次 CI 运行（GitHub 运行器，
7.0 内核）和一次本机 arm64 虚拟机运行（6.8 内核）。amd64 的各项负载分到了不同型号的
CPU，重跑会有几个百分点的出入。短连接负载在多数运行里每种模式会丢失少量事件，多数在
arm64 上；数量取决于机器当时还在做什么，`ebpf/bench` 会随每个样本一起打印。事件速率
最高约 16 万/秒。

| 负载 | 模式 | amd64 运行器 | arm64 运行器 | arm64 本机 | 每单位 CPU（顺序相同） |
| --- | --- | --- | --- | --- | --- |
| TCP 大流量 | 目标模式 | −1.1% | −2.1% | −2.3% | +3.3% / +2.4% / +2.4% |
| UDP 64 字节 | 目标模式 | −6.6% | −10.7% | −6.3% | +8.2% / +12.1% / +6.7% |
| UDP 64 字节 | `--watch` | −1.8% | +0.2% | −0.3% | +2.0% / −0.1% / +0.2% |
| 其他进程的短连接 | 目标模式 | −3.6% | −8.7% | −1.9% | +3.0% / +7.2% / +3.1% |
| 其他进程的短连接 | `--watch` | −1.7% | −4.6% | −1.1% | +2.6% / +2.8% / +1.2% |
| 被观测的短连接 | `--watch` | −0.7% | −4.4% | −2.1% | +12.0% / +23.7% / +24.5% |
| 被观测的短连接 | 目标模式 | −2.0% | −10.1% | −3.0% | +20.0% / +39.6% / +28.7% |

这里的 CPU 数字包含写出与读取事件流的开销，原型的测量不含这部分。

## 适用环境

正式支持：**Linux 6.1 及以上，amd64 与 arm64**，且内核带 BTF。5.8 起的更低版本可能
只有部分能力可用，未经测试。判断依据是内核实际提供的能力，而不是版本号。

| 环境 | 状态 |
| --- | --- |
| 6.1 与当前稳定版，amd64 与 arm64 | 在虚拟机中测过全部场景 |
| 6.6、6.12、6.18 | 测过加载与清理 |
| Ubuntu 22.04、24.04、26.04（GitHub 托管运行器） | 测过全部场景 |
| 本机 arm64 虚拟机（Ubuntu 24.04，6.8 内核） | 测过全部场景，lockdown 除外 |
| 内核 lockdown `integrity` | 测过，可用 |
| 内核 lockdown `confidentiality` | **不可用**：该级别禁止 eBPF 读取内核内存 |
| 容器内 | 拒绝运行：进程号对不上，请在宿主机上运行 |
| WSL2 | **未测试**，很可能与容器一样被拒绝；Windows 一侧始终不可见 |
| RHEL 系发行版、带回移植的 5.x 内核、SELinux enforcing | **未测试** |
| Docker 默认 seccomp 配置 | **未测试**，预期会被拒绝 |
| Tailscale、Cilium、mihomo 的真实部署 | **未测试**：以 TUN 设备、NAT 与路由规则搭建的等效场景覆盖 |

缺少任何条件时，原有诊断照常进行，`kernel_trace.reason_code` 会说明原因：

`not_linux`、`helper_not_found`、`helper_untrusted`、`version_mismatch`、
`no_permission`、`no_btf`、`kernel_unsupported`、`lockdown`、`pid_namespace`、
`process_not_found`、`load_failed`、`timeout`、`helper_exited`。

## 局限

- 只含 TCP：不含 QUIC / HTTP3，也不追踪 DNS。
- 同一个 CPU 上，eBPF 程序打断自己时会被内核跳过。这会计入丢失事件数。出现频率取决于
  机器当时还在做什么：基准测试里从每几千个到每几十万个短连接出现一次；小型虚拟机里
  255 个连接期间最多出现过 76 次。这些运行里被观察进程的 205 个连接仍全部记录到。
  内核不会说明跳过的是谁的事件，因此同样停用“没看到”类结论。
- 只含主动发起的连接；`--watch` 开始后才启动的进程不在范围内，更早建立的连接只出现在
  套接字列表里。
- 网卡驱动在内核建立数据包结构之前丢弃的包（原生 XDP）看不到。
- 隧道的外层数据包是另一条连接，不会与内层连接对应起来。
- 丢包原因 `PKT_TOO_BIG` 与 `IP_OUTNOROUTES` 会生成结论，但无法用 SYN 触发，因此没有
  测试覆盖。新内核新增的丢包原因只列在 JSON 里，不生成结论。

## 许可证

`ebpf/bpf` 里的 eBPF 程序采用 `MIT OR GPL-2.0-only`，因为内核只向 GPL 兼容的程序提供
它们所需的函数。这只适用于该目录；其余部分（包括辅助程序的其他代码）仍使用
[项目许可证](../LICENSE)。辅助程序另含 `cilium/ebpf`（MIT）与 `golang.org/x/sys`
（BSD-3-Clause），见 `ebpf/THIRD_PARTY_NOTICES`。
