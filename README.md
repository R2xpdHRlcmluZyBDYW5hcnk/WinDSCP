# windscp

windscp 是 Windows 10/11 x64 的命令行工具和系统服务。它按程序、系统服务或商店应用身份匹配本机出站流量，通过 [WinDivert](https://reqrypt.org/windivert-doc.html) 设置 0 到 63 的 DSCP。路由器如何处理标记取决于自己的规则。

## 安装与首次使用

从仓库的 **Releases** 下载 x64 安装包及同名的 `.sha256` 文件。v0.1.3 暂不提供 ARM64 安装包。安装包包含 WinDivert 2.2.2 的 x64 签名驱动，首次有规则时服务会尝试加载它。其他网络过滤软件、安全策略或反作弊软件可能影响兼容性。

```powershell
Start-Process .\windscp-0.1.3-x64-Setup.exe -ArgumentList '/install /quiet /norestart' -Wait
```

安装需要管理员批准。安装器没有代码签名证书，使用前请核对构建来源和 SHA-256。安装后打开新终端。

```powershell
windscp status
windscp path
windscp list
```

| 内容 | 默认位置或设置 |
| --- | --- |
| 命令行和服务程序 | %ProgramFiles%\WinDSCP\windscp.exe，加入系统 PATH |
| 服务 | WinDSCP，LocalSystem，自动启动 |
| 全局配置 | %ProgramData%\WinDSCP\config.toml |
| 运行快照 | %ProgramData%\WinDSCP\status.txt |
| 初始配置 | %ProgramFiles%\WinDSCP\default.toml |
| 参考配置 | %ProgramFiles%\WinDSCP\sample.toml |

服务启动时仅在全局配置文件不存在的情况下读取并校验 default.toml，校验成功后才创建全局配置。升级或重启会保留已有配置，包括用户主动清空的规则列表。日常修改请使用 CLI 或编辑 ProgramData 中的 config.toml。

| 服务短名 | 用途 | DSCP |
| --- | --- | --- |
| `wuauserv` | Windows 更新 | 2 |
| `DoSvc` | 传递优化，包括部分应用商店下载 | 2 |
| `UsoSvc` | 更新调度 | 2 |
| `BITS` | 后台智能传输，也可能为其他应用下载 | 2 |

规则只匹配对应服务的独立进程。未运行的服务会在启动后自动匹配。多个服务共用同一进程时会跳过。`windscp status` 中的 `MATCHED` 表示进程符合规则。`WinDivert` 行每隔约 5 秒更新，`tcp` 和 `udp` 统计匹配的包，`changed` 统计实际修改的包，`ambiguous` 表示归属有冲突。计数从本次打开驱动句柄开始。若驱动无法启动，状态显示 `degraded`，服务会重试。

### 流量范围

- 支持 IPv4 和 IPv6 上的非回环出站 TCP、UDP，包括可归属的 STUN。服务可以处理启动前已打开的套接字。应用重新启动后会重新匹配。
- 通过 Windows IP Helper 查询 TCP 的本地和远端地址、端口及进程 ID。UDP 依据本地地址和端口匹配，包含通配绑定。检测到多个进程共用时保留原标记。极短连接、端口快速复用和服务归属变化可能导致漏标或误判。
- 仅修改 DSCP 位并按需更新 IPv4 头校验和，保留 ECN。跳过无法解析的包、分片、ICMP、原生 ESP 和 AH。封装或代理之后只能依据可见的外层套接字识别进程。
- 有规则时，符合过滤条件的包会经用户态处理后重新注入。此过程可能带来开销，队列溢出或发送失败可能丢包。可通过 `lookup_errors` 和 `send_errors` 排查查询及发送错误。清空规则或停止服务会关闭本工具的 WinDivert 句柄。

原有 Windows QoS 策略无需清除，windscp 也不会改动它们。如果两者命中同一进程，需要抓包确认最终的 DSCP。查看配置和状态无需提权。修改配置时，普通终端会请求 UAC，管理员终端可直接执行。普通用户只有数据目录的读取权限，主机上的用户能查看规则，请勿将凭据放入配置。

## 实时更新

命令按“类型 + 目标”更新一条规则。完整路径和文件名可以同时存在。建议先用一个独立的测试程序验证。

```powershell
windscp set exe game.exe 4
windscp set exe 'C:\Games\Example\game.exe' 2
windscp set service DoSvc 2
windscp set appid 'Microsoft.WindowsCalculator_8wekyb3d8bbwe!App' 4
windscp set package 'Microsoft.WindowsCalculator_8wekyb3d8bbwe' 4
windscp remove exe 'C:\Games\Example\game.exe'
windscp inspect 1234
windscp status
```

- **exe** 接受单个文件名或绝对路径，忽略大小写并统一斜杠。路径按进程映像路径比较。请用实际路径，不要使用环境变量、通配符或相对路径。
- **service** 使用服务短名。服务每轮查询服务控制管理器，将名称解析成当前 PID。若多个活动服务共用 PID，会跳过该服务匹配并在状态中显示 SKIP。禁止给整个 svchost.exe 设置 EXE 规则。
- **appid** 使用 Windows 应用用户模型 ID（AUMID），通常是 包系列名!应用 ID。可以用 Get-StartApps 或 windscp inspect PID 查询。商店商品页面的数字或字母商品编号无法直接作为 AUMID 使用。
- **package** 按包系列名（PFN）匹配同一包中具备该身份的进程。进程若未上报应用身份，可以使用 EXE 规则。

优先级从高到低为服务、AUMID、包系列名、完整路径、文件名。删除高优先级规则后，会重新选择其余匹配规则。DSCP 0 是显式标记值，撤销规则请用 remove。

## 批量配置

以下最后两条命令都会**替换所有 windscp 规则**。`import-sample` 在执行时读取安装目录中的 sample.toml。`apply` 读取指定文件，适合导入自行保存的配置。导入前可用 `check` 验证文件。

```powershell
windscp check "$env:ProgramFiles\WinDSCP\sample.toml"
windscp import-sample
windscp apply .\my-rules.toml
```

手动修改配置时使用 UTF-8。最小配置为 version = 1 和 rules = []，各占一行。带规则的文件示例如下。

```toml
version = 1

[[rules]]
kind = "service"
target = "DoSvc"
dscp = 2
```

服务每轮扫描后等待 500 毫秒，CLI 写入使用单写入锁、同目录临时文件和原子替换。更改无需重启服务。手动编辑出现语法错误时会报告 degraded，继续使用内存中上一份有效配置。服务重启时如果文件仍无效则从空规则开始。配置错误可通过 check 定位，再用 apply 应用修复好的文件。

## 升级与卸载

升级前提高 Cargo.toml 中的三段版本号。安装更高版本会保留现有全局配置。可在 Windows 已安装的应用中卸载，或使用原安装包。

```powershell
Start-Process .\windscp-0.1.3-x64-Setup.exe -ArgumentList '/uninstall /quiet /norestart' -Wait
```

卸载移除服务、程序和本工具增加的 PATH 项，保留 ProgramData 配置目录。

## 构建与测试

在目标架构的 Windows 上安装对应的 Rust stable MSVC 工具链、Visual Studio C++ 构建工具、Windows SDK 和 .NET 8 或更高版本 SDK。构建脚本在 target 下安装指定版本的 WiX 5 工具，校验服务程序和安装包的 PE 架构。输出位于 dist 目录。

```powershell
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
.\verify.ps1
.\build.ps1
```

推送到 main、提交拉取请求或手动运行 **Windows installer** 会触发构建。在干净的 Windows runner 上，tests/installer.ps1 会安装服务、启动专用测试进程、验证实时更改及重启、卸载并检查 PATH 和配置。不要在已有安装的机器上运行这个安装测试。

[`verify.ps1`](verify.ps1) 用固定版本的 [Verus](https://github.com/verus-lang/verus) 验证 [src/mark.rs](src/mark.rs) 中的生产函数。前提是调用方提供正确的匹配结果、服务数量、套接字归属和进程存活状态。证明覆盖规则优先级、共享服务宿主保护、归属冲突、DSCP 位与 ECN 保留。脚本还会确认故意破坏 ECN 的副本无法通过验证。Windows 查询结果、抓包驱动、包解析、校验和和实际网络行为未纳入这些证明。

## 许可证

WinDSCP 采用 [MIT 许可证](LICENSE)。安装包动态加载的 [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) 按 LGPLv3 分发，安装目录提供原版许可文本 `WinDivert-LICENSE.txt` 和对应源码 `WinDivert-source.zip`。
