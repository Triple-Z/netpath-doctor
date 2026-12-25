# Contributing to NetPath-Doctor

感谢愿意改进 NetPath-Doctor！提交 PR 前请先阅读下面的架构约束与验证流程。

## 架构铁律

1. **零第三方依赖**
   - `go.mod` 只保留标准库，不引入任何外部模块（`require` 保持为空，不产生 `go.sum` 依赖）。
   - 如确需新增依赖，必须先开 Issue 讨论，说明无法用标准库实现的原因与体积/供应链影响。
   - 唯一例外是独立 Go 模块 `ebpf/`（可选辅助程序 `netpath-doctor-ebpf`）：它的二进制只允许链接 `github.com/cilium/ebpf` 与 `golang.org/x/sys`，由 CI 检查。主模块不得引用它；两边共用的协议放在只用标准库的 `internal/ktrace`。

2. **解析层保持纯 Go、无 OS build tag**
   - `internal/parse/*` 下的代码只做文本解析，禁止添加 `//go:build darwin` / `linux` 等操作系统标签，也不得调用 OS 专属 API。
   - 这样任意平台（macOS / Linux / CI 容器）都能跑全量解析单元测试，解析样例（`ifconfig`、`route`、`scutil`、`ip route`、`/proc` 等）的回归风险最低。

3. **OS 特定采集统一收敛到 `internal/platform`**
   - 通过 `//go:build` 隔离各系统实现（`collector_darwin.go`、`collector_linux.go`、`collector_other.go` 等），并实现 `Collector` 接口。
   - 应用层探针（`internal/probe`）与渲染/规则层（`internal/diagnose`、`internal/render`）保持跨平台。
   - 暂不支持的系统（如 Windows）也必须能编译通过，并在采集层返回明确错误，而不是让整个 CLI 无法构建。

4. **全程只读**
   - 工具只做诊断，不修改路由、DNS、防火墙、代理或任何系统配置；新增采集逻辑不得写入系统状态。
   - 仅当用户显式传 `--ebpf` 时，才允许临时加载只用于观测的 eBPF 程序：只用 `tp_btf`，不固定（pin）任何对象，内核函数须在 `ebpf/bpf/object_test.go` 的白名单内；逐包挂载点只在目标模式的探针窗口启用。

5. **静态单二进制**
   - 构建目标显式设置 `CGO_ENABLED=0`，确保 `darwin`/`linux` 的 `amd64`/`arm64` 产物不隐式依赖 `glibc` 等动态库。

## 本地开发

需要 Go 1.23+（以 `go.mod` 为准）。

```sh
make build                      # 构建 bin/netpath-doctor（CGO_ENABLED=0）
make test                       # go test -race ./...
make vet                        # go vet ./...
make build-all                  # 交叉编译 darwin/linux × amd64/arm64 到 dist/
make install INSTALL_DIR=~/.local/bin
make clean                      # 清理构建产物
```

提交 PR 前请至少运行：

```sh
make vet && make test && make build-all
```

提交信息建议使用 Conventional Commits（如 `feat:`、`fix:`、`docs:`、`ci:`），并确保 `git status` 中不包含 `bin/`、`dist/` 等构建产物。CI 会在 `ubuntu-latest` 与 `macos-latest` 上执行 `go vet ./...`、`go test -race ./...` 与静态交叉编译校验。

### eBPF 辅助程序（`ebpf/`）

需要 Go 1.25+。编译好的目标文件已提交，因此构建不需要 clang，也可以在 macOS 上交叉编译：

```sh
make build-ebpf                 # 输出 bin/netpath-doctor-ebpf（Linux）
(cd ebpf && go vet ./... && go test ./...)
```

修改 `ebpf/bpf/ktrace.bpf.c` 后，须在 Linux 上用 clang-18 重新生成并一起提交，CI 会逐字节比对：

```sh
sudo apt-get install clang-18 llvm-18 libbpf-dev
make generate-ebpf
```

集成测试会创建网络命名空间并加载 eBPF 程序，请只在可丢弃的虚拟机里以 root 运行（macOS 可用 [Lima](https://github.com/lima-vm/lima)）：

```sh
make ebpf-test-binaries
cd ebpf && go test -c -o bin/integration.test ./integration && cd integration
sudo env "PATH=$PATH" NPD_INTEGRATION=1 ../bin/integration.test -test.v
```

开销用 `ebpf/bench` 测量（需要 root、iperf3 与至少 4 个 CPU）；改动挂载点时请附上结果。

## 重新录制终端演示

`docs/assets/demo.tape` 是 [Charm VHS](https://github.com/charmbracelet/vhs) 脚本，
用来录制终端演示。装好 VHS 后在仓库根目录执行：

```sh
brew install vhs                   # macOS；其它安装方式见 VHS 文档
vhs docs/assets/demo.tape          # 按脚本里的 Output 写入 docs/assets/demo.gif
```

脚本的 `Output` 指令指向 `docs/assets/demo.gif`，所以录制产物就是这个文件。
README 里引用的 `docs/assets/demo-topology.svg` 是手工维护的矢量图，不由该脚本生成；
输出格式变化时请重新录制，并按需手工更新该 SVG。

录制结果取决于本机环境：要复现「fake-IP TUN 吞掉 SSH」的画面，需要 Clash/Mihomo
（或 Surge）的 fake-IP TUN 处于开启状态，且没有针对 `github.com:22` 的 `DIRECT` 规则。
输出语言跟随 `--lang` / `NETPATH_LANG` / `LANG`，录制英文版可先
`export NETPATH_LANG=en`。

## 许可证注意事项

- 本仓库用户态 Go 代码采用 **MITNC**（MIT + NO CLAUDE License，`MITNC-1.0`，见根目录 `LICENSE`）。提交贡献即表示你同意以相同许可证发布你的改动，并保留许可证中的通知与排除条款。
- 只有 `ebpf/bpf` 目录里的内核态程序（`ktrace.bpf.c` 及其编译产物）采用 `MIT OR GPL-2.0-only`，内核可见的许可证声明为 `Dual MIT/GPL`，以满足内核对 GPL 兼容程序的要求，许可证文本见 `ebpf/bpf/LICENSE`。辅助程序的其余 Go 代码仍为 `MITNC`。
- 该目录的代码必须是原创：不得从本仓库的 MITNC 代码复制，也不得引入其他许可证的代码。向该目录提交贡献，即表示你同意以上述双许可证发布。
- 更新辅助程序的依赖时，请同步更新 `ebpf/THIRD_PARTY_NOTICES`。
