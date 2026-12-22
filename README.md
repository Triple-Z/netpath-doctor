# NetPath-Doctor

多代理共存下的 AI 工具链网络诊断器（Go 单二进制 CLI）。

当一台机器上同时跑着 Clash/Mihomo（fake-ip TUN）、Tailscale、Shadowrocket、企业 VPN 时，
「AI 工具链连不上」往往不是单纯的 DNS 问题。NetPath-Doctor 把整条链路画出来，
并指出在哪一层被劫持、冲突或吞掉：

```
[进程] → [环境变量代理] → [系统代理] → [DNS 解析链] → [路由命中] → [出口网卡 & 归属]
      → [TCP 握手] → [应用层首包] → [TLS] → [HTTP/1.1 & HTTP/2] → [WebSocket] → [SSE]
```

## 快速开始

```sh
make build                                  # 输出 bin/netpath-doctor
make install INSTALL_DIR=~/.local/bin       # 或默认装到 GOBIN / GOPATH/bin

netpath-doctor api.anthropic.com            # AI API 链路
netpath-doctor http://www.google.com        # 明文 HTTP 链路
netpath-doctor github.com:22                # 非 HTTP 端口被 fake-ip TUN 吞掉的经典案例
netpath-doctor --ws --sse https://api.openai.com/v1
netpath-doctor --json api.anthropic.com     # 机器可读
netpath-doctor --proc opencode              # 进程模式：列出该进程全部套接字并分类
netpath-doctor --pid 20005
```

## 特性

- **三路 DNS**：系统解析 / 裸 UDP:53 / TLS 校验的 DoH 参考答案，能区分「resolver 配置问题」与「网络层透明劫持」
- **Fake-IP 识别**：`198.18.0.0/15` 等常见 fake-ip 段 + `--fakeip-range` 自定义段
- **TUN 归属推断**：结合网卡地址、路由形态、`ps` 进程列表与 `networksetup` 服务名
- **应用层首包探测**：TCP 成功但服务端沉默 → 直接判定「连接被 Fake-IP TUN 吞掉」
- **代理冲突判定**：环境变量代理端口失联、代理地址本身是 fake-IP、双重代理、`NO_PROXY` 漏 localhost
- **TLS MITM 判定**：证书 Issuer 特征串 + 自签名 + 未知 CA
- **HTTP/1.1 & HTTP/2** 实测，401/403 正确判为「链路通、缺鉴权」
- **WebSocket Upgrade**（RFC 6455 自实现）与 **SSE 流式保活** 探针
- **跨平台抽象**：`darwin` + `linux` 通过 build tag 隔离，`GOOS=linux go build ./...` 零错误
- **零第三方依赖**，全程只读，不修改任何系统设置

## 支持平台

| 平台 | 采集层 | 应用层探针 |
| --- | --- | --- |
| macOS | 完整（`scutil` / `route` / `ifconfig` / `netstat` / `lsof` / `dscacheutil` / `networksetup`） | 完整 |
| Linux | 基础路由与网卡（`ip` / `resolvectl` / `sysfs` / `ss` / `/proc`） | 完整 |
| 其它 | 返回明确错误 | 完整 |

eBPF socket 级归因留给 v0.2，接口已在 `internal/platform/platform.go` 预留。

## 文档

- [架构设计](docs/architecture.md)

## 开发

```sh
go test -race ./...
GOOS=linux  GOARCH=amd64 go build ./...
GOOS=linux  GOARCH=arm64 go build ./...
GOOS=darwin GOARCH=arm64 go build ./...
```
