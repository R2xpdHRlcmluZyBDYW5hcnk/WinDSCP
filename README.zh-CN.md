# WinDSCP

[English](README.md) · 简体中文

WinDSCP 按可执行文件、Windows 服务或应用包为出站 IP 数据包设置 DSCP 值（0–63），支持 IPv4 和 IPv6。路由器或网络策略决定如何处理这些标记。

## 安装

在 Windows 10 或 11 x64 上，下载[最新版安装包](https://github.com/R2xpdHRlcmluZyBDYW5hcnk/WinDSCP/releases/latest)。NSIS 安装包本身未签名，内含已签名的 WinDivert 驱动。请先核对下载页提供的 SHA-256 校验值，再以管理员身份运行安装包。

WinDSCP 服务会自动启动。打开新终端，查看已配置的规则和当前匹配的进程。

```powershell
windscp list
windscp status
```

首次安装时，[默认规则](default.toml) 为 `wuauserv`、`DoSvc`、`UsoSvc` 和 `BITS` 设置 DSCP 2。传递优化和 BITS 也可能为其他应用下载内容。

## 管理规则

用 `windscp inspect <PID>` 查询进程的路径、服务和应用标识。多条规则同时匹配时，按下表从上到下的顺序取第一条。

| 匹配目标 | PowerShell 示例 |
| --- | --- |
| 服务短名 | `windscp set service DoSvc 8` |
| 应用用户模型 ID（AUMID） | `windscp set appid 'Microsoft.WindowsCalculator_8wekyb3d8bbwe!App' 8` |
| 包系列名 | `windscp set package 'Microsoft.WindowsCalculator_8wekyb3d8bbwe' 4` |
| 完整路径 | `windscp set exe 'C:\Tools\example.exe' 8` |
| 文件名 | `windscp set exe example.exe 4` |

修改规则需要管理员权限，无需重启。将 DSCP 设为 `0` 会把数据包的 DSCP 位清零。要删除表中最后一条规则，运行 `windscp remove exe example.exe`。

WinDSCP 会自动重载 `%ProgramData%\WinDSCP\config.toml`，升级和卸载都会保留该文件。导入 [TOML 配置](sample.toml) 前可用 `windscp check .\rules.toml` 检查格式。**`windscp apply .\rules.toml` 会替换全部规则。**

### 子进程

所有规则类型都支持在对应的 `[[rules]]` 下设置 `include_children = true`。默认关闭继承。用 CLI 修改已有规则时，省略该选项会保留原设置。

```powershell
windscp set exe example.exe 4 --include-children
windscp set exe example.exe 4 --include-children=false
```

进程优先使用自己的规则，包括 DSCP 0。没有直接命中时，沿进程树向上查找，继承最近一个已开启继承的祖先进程的生效规则。如果子进程的规则只作用于自身，孙进程仍可继承祖父进程的规则。

`windscp status` 中的 `inherited_from` 表示规则来源进程的 PID。若游戏由独立服务代为启动，或启动器在 WinDSCP 识别前就已退出，可能需要给游戏单独设置规则。

## 检查流量

`windscp status` 用 `MATCHED` 标出命中规则的进程，`changed` 显示所有进程累计改写的包数。要确认某条连接的实际 DSCP 值，可在网卡上抓包检查。

只标记本机发出的数据包，包括应用发给对方的回复。入站包保留原标记。WinDSCP 跳过回环流量、IP 分片以及多个服务共用同一进程时的服务规则。

TCP 和 UDP 通过 Windows 套接字表识别归属。对 ICMP、ICMPv6 和其他 IP 协议，WinDSCP 根据新观察到的 WinDivert 流事件识别进程。原始套接字可以提供进程信息，但 Windows 可能将 `ping.exe` 的请求归给系统（PID 4），隧道也可能隐藏原始应用。无法识别、归属冲突或仅能归到系统时保留原标记。`icmp`、`icmpv6` 和 `other_ip` 分别统计匹配包数。

## 许可证

WinDSCP 采用 [MIT 许可证](LICENSE)。安装包包含 WinDivert 2.2.2 及其 LGPLv3 许可证。可[直接下载 WinDivert 源码（ZIP）](https://codeload.github.com/basil00/WinDivert/zip/refs/tags/v2.2.2)，也可在对应版本的发布页单独下载同一份源码包。
