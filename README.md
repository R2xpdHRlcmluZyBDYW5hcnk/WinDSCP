# windscp

windscp 在 Windows 10/11 x64 上以系统服务运行。它把选中的进程加入 Windows Job Object，由系统为这些进程的出站流量设置 0 到 63 的 DSCP。无需 WinDivert。路由器怎样使用这些值取决于自己的规则。

## 安装与首次使用

从仓库的 **Releases** 下载 `windscp-0.1.2-x64-Setup.exe` 和同名的 `.sha256` 文件。静默安装可在 PowerShell 中使用下面的命令。

```powershell
Start-Process .\windscp-0.1.2-x64-Setup.exe -ArgumentList '/install /quiet /norestart' -Wait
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

安装器将 [default.toml](default.toml) 和 [sample.toml](sample.toml) 作为独立文件安装在程序旁边。两个文件都只包含下表中的四条规则，规则内容没有编译进 windscp.exe。

服务启动时仅在全局配置文件不存在的情况下读取并校验 default.toml，校验成功后才创建全局配置。升级或重启会保留已有配置，包括用户主动清空的规则列表。日常修改请使用 CLI 或编辑 ProgramData 中的 config.toml。

| 服务短名 | 用途 | DSCP |
| --- | --- | --- |
| `wuauserv` | Windows 更新 | 2 |
| `DoSvc` | 传递优化，包括部分应用商店下载 | 2 |
| `UsoSvc` | 更新调度 | 2 |
| `BITS` | 后台智能传输，也可能为其他应用下载 | 2 |

规则只匹配对应服务的独立进程。未运行的服务会在启动后自动匹配。多个服务共用同一进程时会跳过。查看 `windscp status` 可以区分已配置的规则数与当前已绑定的进程数。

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

## 验证和限制

- status 显示服务状态、配置版本以及每个匹配进程的结果。APPLIED 表示已设置并读回 Job 标志，实际网卡发包和路由决策应另行验证。快照变化时刷新，空闲时约每 10 秒刷新一次。
- 应用启动到被发现有时间差，早于绑定的首包可能漏标。若出口按首包选择，请在 APPLIED 后新建连接。热更新可能改变旧连接后续包的标记，路由器已有连接状态未必随之改变。
- 规则作用于整个进程，无法分离同一进程中的不同用途。多个服务共用宿主时，轮询检测到变化后会撤掉服务标记，变化到检测之间存在时间窗。P2P、代理和 VPN 可能改变实际发包进程。
- 每个目标进程独占一个作业，子进程单独匹配。Windows 不允许进程脱离已加入的作业。删除规则或正常停止服务会关闭作业网络控制，作业关系可保留至进程退出。异常终止服务后应恢复服务并检查状态，必要时重启目标程序。不会因关闭作业句柄终止程序。
- 受保护进程、关键进程和已有不兼容作业的进程可能跳过或报错。服务不会尝试绕过这些限制。在游戏或反作弊程序上使用前自行评估兼容性。

## 升级与卸载

升级前提高 Cargo.toml 中的三段版本号。安装更高版本会保留现有全局配置。可在 Windows 已安装的应用中卸载，或使用原安装包。

```powershell
Start-Process .\windscp-0.1.2-x64-Setup.exe -ArgumentList '/uninstall /quiet /norestart' -Wait
```

卸载移除服务、程序和本工具增加的 PATH 项，保留 ProgramData 配置目录。

## 构建与测试

在 Windows x64 上安装 Rust stable MSVC 工具链、Visual Studio C++ 构建工具、Windows SDK 和 .NET 8 或更高版本 SDK。构建脚本在 target 下安装指定版本的 WiX 5 工具并使用本地扩展缓存。最终交付物为 dist 下的 EXE 和校验文件。

```powershell
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
.\build.ps1
```

推送到 main、提交拉取请求或手动运行 **Windows installer** 会触发构建。在干净的 Windows runner 上，tests/installer.ps1 会安装服务、启动专用测试进程、验证实时更改及重启、卸载并检查 PATH 和配置。不要在已有安装的机器上运行这个安装测试。

## 发布

先更新 Cargo.toml 和 Cargo.lock 中的版本号。**Release Windows installer** 会复用完整的构建和安装测试，验证 SHA-256 后，将 EXE、校验文件和 MIT 许可证附到 GitHub Release。Actions 临时产物保留 3 天，Release 附件独立保存。

- 在 Actions 中从 main 手动运行发布工作流。默认创建草稿，检查附件后可在 Releases 页面发布。取消勾选草稿选项可直接发布。
- 也可以推送与 Cargo.toml 版本一致的标签，例如 `v0.1.2`，触发自动发布。已存在的同名发布或草稿不会被覆盖。

Windows API 参考：[作业的网络控制](https://learn.microsoft.com/zh-cn/windows/win32/api/winnt/ns-winnt-jobobject_net_rate_control_information)、[作业对象](https://learn.microsoft.com/zh-cn/windows/win32/procthread/job-objects)、[进程权限与嵌套限制](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject)、[读取 AUMID](https://learn.microsoft.com/en-us/windows/win32/api/appmodel/nf-appmodel-getapplicationusermodelid)。

## 许可证

本项目采用 [MIT 许可证](LICENSE)。
