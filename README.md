# WinDSCP

English · [简体中文](README.zh-CN.md)

WinDSCP sets the DSCP value (0–63) on outgoing IP packets by executable, Windows service, or packaged app. It supports IPv4 and IPv6. Your network decides how to treat marked traffic.

## Install

Download the [latest x64 installer](https://github.com/R2xpdHRlcmluZyBDYW5hcnk/WinDSCP/releases/latest) for Windows 10 or 11. The unsigned NSIS installer includes a signed WinDivert driver. Check the installer against the published SHA-256 checksum before running it as administrator.

The WinDSCP service starts automatically. Open a new terminal to see the configured rules and matching processes.

```powershell
windscp list
windscp status
```

On first install, the [default rules](default.toml) set DSCP 2 for `wuauserv`, `DoSvc`, `UsoSvc`, and `BITS`. Delivery Optimization and BITS can also download content for other apps.

## Manage rules

Use `windscp inspect <PID>` to find a process’s path, services, and app identifiers. If several rules match, the first matching type in the table takes priority.

| Target | PowerShell example |
| --- | --- |
| Service short name | `windscp set service DoSvc 8` |
| Application User Model ID (AUMID) | `windscp set appid 'Microsoft.WindowsCalculator_8wekyb3d8bbwe!App' 8` |
| Package family name | `windscp set package 'Microsoft.WindowsCalculator_8wekyb3d8bbwe' 4` |
| Full path | `windscp set exe 'C:\Tools\example.exe' 8` |
| File name | `windscp set exe example.exe 4` |

Rule changes require administrator approval and take effect without a restart. A value of `0` clears the DSCP bits. To delete the last rule in the table, run `windscp remove exe example.exe`.

WinDSCP reloads `%ProgramData%\WinDSCP\config.toml` automatically. The file survives upgrades and uninstallation. To import a [TOML file](sample.toml), validate it with `windscp check .\rules.toml` first. **`windscp apply .\rules.toml` replaces all rules.**

### Child processes

Every rule type supports `include_children = true` in its `[[rules]]` entry. Inheritance is off by default. Omit the CLI option when editing a rule to keep its current setting.

```powershell
windscp set exe example.exe 4 --include-children
windscp set exe example.exe 4 --include-children=false
```

A process uses its own matching rule first, even for DSCP 0. Otherwise it inherits from the nearest ancestor whose winning rule enables inheritance. A child-only override leaves the original rule in effect for grandchildren.

`windscp status` shows the source PID as `inherited_from`. WinDSCP follows the Windows process tree. A game started by an independent service or a launcher that exits before detection may need its own rule.

## Check traffic

`windscp status` shows `MATCHED` for processes that match a rule. `changed` shows the total number of packets rewritten across all processes. Use a packet capture to confirm the DSCP value for a specific connection.

Only outbound packets, including replies sent by the application, are eligible. Incoming packets keep their original markings. WinDSCP skips loopback traffic, fragments, and service rules on shared hosts.

TCP and UDP use Windows socket tables. For ICMP, ICMPv6, and other IP protocols, WinDSCP uses socket events observed by WinDivert. A raw socket can identify its owner. Windows can attribute requests from `ping.exe` to System (PID 4), and a tunnel can hide the original application. Missing, conflicting, or system-only ownership leaves the packet unchanged. The `icmp`, `icmpv6`, and `other_ip` counters show matches.

## License

WinDSCP is [MIT licensed](LICENSE). The installer includes WinDivert 2.2.2 and its LGPLv3 license. [Download the WinDivert source (ZIP)](https://codeload.github.com/basil00/WinDivert/zip/refs/tags/v2.2.2) or get the same archive alongside the installer on the release page.
