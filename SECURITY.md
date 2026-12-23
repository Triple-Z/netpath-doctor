# Security Policy

## 只读设计边界

NetPath-Doctor 是一个**只读诊断工具**：

- 不修改系统路由表、DNS 配置、防火墙规则、代理设置或任何系统/用户配置；
- 不安装服务、不加载内核模块、不写入系统目录；
- 仅调用只读系统命令/接口采集状态（如 `scutil`、`route`、`ifconfig`、`netstat`、`lsof`、`ip`、`/proc` 等），并只对用户指定的目标发起应用层探针（DNS / TCP / TLS / HTTP / WebSocket / SSE）；
- 不包含遥测，不会把诊断结果上传到任何服务器；报告只输出到本地终端或本地文件。

任何试图绕过只读边界（例如诱导工具修改系统配置、执行任意命令）的路径都视为安全问题。请同时注意：诊断输出可能包含进程命令行、环境变量代理配置、证书信息等本机敏感信息，分享前务必使用 `--redact`（例如 `netpath-doctor --redact <target>` 或 `netpath-doctor --json --redact <target>`）。

## 报告安全或隐私脱敏问题

如果你发现以下问题，**请不要公开提交 Issue**：

- 只读边界被绕过，或存在命令注入/任意文件读写；
- `--redact` 脱敏不完整，导致密码、Token、Cookie、代理凭据或内网隐私泄露；
- 其他可能影响用户主机或隐私的缺陷。

请通过 GitHub 私密漏洞报告提交：

<https://github.com/Triple-Z/netpath-doctor/security/advisories/new>

报告中请尽量包含：

- 受影响的版本（`netpath-doctor --version`）与操作系统/架构；
- 问题描述、影响范围与复现步骤；
- 复现所需的**脱敏后**命令与输出（切勿附带真实密码、Token、Cookie 或未脱敏原始日志）；
- 如有可能，给出修复建议。

我们会尽快确认收到报告并在修复发布后同步说明。一般功能缺陷、诊断结果不准确或文档问题请直接使用公开 Issue 模板反馈。
