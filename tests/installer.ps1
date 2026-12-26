#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$KeepInstalled, [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$PreviousSha256)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$version = (Get-Content -LiteralPath (Join-Path $root 'Cargo.toml') | Select-String '^version = "(\d+\.\d+\.\d+)"$').Matches[0].Groups[1].Value
$arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$setup = @(Get-Item -LiteralPath (Join-Path $root "dist\windscp-$version-$arch-Setup.exe"))
if ($setup.Count -ne 1) { throw "Expected one $arch installer in dist" }
$program = Join-Path $env:ProgramFiles 'WinDSCP'
$cli = Join-Path $program 'windscp.exe'
$dataDir = Join-Path $env:ProgramData 'WinDSCP'
$config = Join-Path $dataDir 'config.toml'
$folder = Join-Path ([IO.Path]::GetTempPath()) ('WinDSCPSmoke-' + [guid]::NewGuid().ToString('N'))
$probeName = 'WinDSCPTest-' + [guid]::NewGuid().ToString('N') + '.exe'
$probe = Join-Path $folder $probeName
function Test-SystemPath {
    $entries = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';'
    return @($entries | Where-Object { $_.TrimEnd('\') -eq $program }).Count -eq 1
}
function Invoke-Setup([string]$Mode) {
    $logPath = Join-Path $folder "$Mode.log"
    $p = Start-Process -FilePath $setup[0].FullName -WindowStyle Hidden -Wait -PassThru -ArgumentList "/$Mode /quiet /norestart /log ""$logPath"""
    if ($p.ExitCode -ne 0) { throw "Installer failed: $($p.ExitCode). See $logPath" }
}
function Invoke-Client {
    $s = & $cli @args
    if ($LASTEXITCODE -ne 0) { throw "CLI failure: $args" }
    return $s
}
function Wait-Snapshot([string]$Expected) {
    for ($i=0; $i -lt 50; $i++) {
        $statusFile = Join-Path $script:dataDir 'status.txt'
        if (Test-Path -LiteralPath $statusFile) {
            $snapshot = [IO.File]::ReadAllText($statusFile)
            if ($snapshot -match $Expected) { return }
        }
        Start-Sleep -Milliseconds 200
    }
    throw "Expected $Expected, got $snapshot"
}
# Requires a clean, empty configuration from the preceding installer tests.
function Test-FamilyRules {
    $serviceName = 'WinDSCPFamilyProbe'
    $dir = Join-Path $program 'FamilyTest'
    $serviceFile = Join-Path $dir 'WinDSCPFamilyProbe.exe'
    $branchName = 'WinDSCPBranch.exe'
    $leafName = 'WinDSCPLeaf.exe'
    $branchFile = Join-Path $dir $branchName
    $leafFile = Join-Path $dir $leafName
    if ((Test-Path -LiteralPath $dir) -or (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) {
        throw 'Unexpected pre-existing family probe'
    }
    $null = New-Item -ItemType Directory -Path $dir
    $registered = $false
    try {
        $examples = Join-Path $root 'target\debug\examples'
        Copy-Item -LiteralPath (Join-Path $examples 'family_probe.exe') -Destination $serviceFile
        Copy-Item -LiteralPath $serviceFile -Destination $branchFile
        Copy-Item -LiteralPath (Join-Path $examples 'udp_probe.exe') -Destination $leafFile
        $result = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
            Name=$serviceName; DisplayName=$serviceName; PathName=('"'+$serviceFile+'"')
            ServiceType=[byte]16; StartMode='Manual'; StartName='NT AUTHORITY\LocalService'
        }
        if ($result.ReturnValue -ne 0) { throw "Probe service creation failed $($result.ReturnValue)" }
        $registered = $true
        Start-Service -Name $serviceName
        $parent = (Get-CimInstance Win32_Service -Filter "Name='$serviceName'").ProcessId
        for ($i=0; $i -lt 50; $i++) {
            $branch = (Get-CimInstance Win32_Process -Filter "Name='$branchName' AND ParentProcessId=$parent").ProcessId
            if ($branch) {
                $leaf = (Get-CimInstance Win32_Process -Filter "Name='$leafName' AND ParentProcessId=$branch").ProcessId
                if ($leaf) { break }
            }
            Start-Sleep -Milliseconds 100
        }
        if (!$parent -or !$branch -or !$leaf) { throw 'Missing probe process tree' }
        Invoke-Client set service $serviceName 2
        Wait-Snapshot "(?s)^running \w+ rules=1 tracked=1\b.*MATCHED pid=$parent dscp=2 Service $serviceName"
        Invoke-Client set service $serviceName 2 --include-children
        Wait-Snapshot "MATCHED pid=$branch dscp=2 Service $serviceName inherited_from=$parent\b"
        Wait-Snapshot "MATCHED pid=$leaf dscp=2 Service $serviceName inherited_from=$parent\b"
        if (!(@(Invoke-Client list) -match "^2\tService\t$serviceName\t.*\ttrue$")) { throw 'Missing inheritance flag' }
        # The leaf is the only sender. A fresh driver handle starts at zero.
        & sc.exe control $serviceName 181
        if ($LASTEXITCODE) { throw 'Could not signal the family probe' }
        Wait-Snapshot '(?m)^WinDivert tcp=0 udp=[1-9]\d* changed=[1-9]\d* .*lookup_errors=0 send_errors=0'
        Invoke-Client set exe $branchName 4
        Wait-Snapshot "MATCHED pid=$branch dscp=4 Exe WinDSCPBranch\.exe\r?\n"
        Wait-Snapshot "MATCHED pid=$leaf dscp=2 Service $serviceName inherited_from=$parent\b"
        Invoke-Client set exe $branchName 4 --include-children
        Wait-Snapshot "MATCHED pid=$leaf dscp=4 Exe WinDSCPBranch\.exe inherited_from=$branch\b"
        Invoke-Client set exe $branchName 8
        Wait-Snapshot "MATCHED pid=$leaf dscp=8 Exe WinDSCPBranch\.exe inherited_from=$branch\b"
        Invoke-Client set exe $leafFile 0
        Wait-Snapshot "MATCHED pid=$leaf dscp=0 Exe $([regex]::Escape($leafFile))\r?\n"
        Invoke-Client remove exe $leafFile
        Wait-Snapshot "MATCHED pid=$leaf dscp=8 Exe WinDSCPBranch\.exe inherited_from=$branch\b"
        Invoke-Client set exe $branchName 4 --include-children=false
        Wait-Snapshot "MATCHED pid=$leaf dscp=2 Service $serviceName inherited_from=$parent\b"
        Invoke-Client remove exe $branchName
        Restart-Service -Name WinDSCP
        Wait-Snapshot "MATCHED pid=$leaf dscp=2 Service $serviceName inherited_from=$parent\b"
        Invoke-Client set service $serviceName 2 --include-children=false
        Wait-Snapshot '^running \w+ rules=1 tracked=1\b'
        Invoke-Client remove service $serviceName
        Wait-Snapshot '^running \w+ rules=0 tracked=0\b'
        Write-Output 'PASS - service inheritance, grandchild UDP, direct overrides, nearest recursive rule, reload and restart'
    } finally {
        if ($registered) {
            Stop-Service -Name $serviceName -ErrorAction SilentlyContinue
            & sc.exe delete $serviceName
            if ($LASTEXITCODE) { throw 'Probe service cleanup failed' }
        }
        foreach ($file in $serviceFile,$branchFile,$leafFile) {
            if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
        }
        [IO.Directory]::Delete($dir)
    }
}
# The caller has already verified that this is a clean test machine.
function Test-RawRules {
    $testPath = (Get-Process -Id $PID).Path
    Invoke-Client set exe $testPath 12
    $address = $null
    $neighbor = $null
    try {
        Wait-Snapshot "MATCHED pid=$PID dscp=12 "
        # Give an IPv4-only hosted runner a disposable, on-link IPv6 destination.
        $v6 = '2001:db8:16::2'
        if ($env:GITHUB_ACTIONS -eq 'true') {
            $iface = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex
            $address = New-NetIPAddress -InterfaceIndex $iface -AddressFamily IPv6 -IPAddress '2001:db8:16::1' -PrefixLength 64 -PolicyStore ActiveStore
            $null = New-NetNeighbor -InterfaceIndex $iface -IPAddress $v6 -LinkLayerAddress '02-00-00-00-00-16' -State Permanent -PolicyStore ActiveStore
            $neighbor = Get-NetNeighbor -InterfaceIndex $iface -IPAddress $v6
            Start-Sleep -Seconds 3
        }
        foreach ($six in $false,$true) {
            $family = if ($six) { [Net.Sockets.AddressFamily]::InterNetworkV6 } else { [Net.Sockets.AddressFamily]::InterNetwork }
            $dst = if ($six) { $v6 } else { '192.0.2.123' }
            $echo = if ($six) { 58 } else { 1 }
            foreach ($protocol in $echo,253) {
                $socket = [Net.Sockets.Socket]::new($family, [Net.Sockets.SocketType]::Raw, [Enum]::ToObject([Net.Sockets.ProtocolType], [int]$protocol))
                try {
                    Write-Output "Sending protocol $protocol over $family"
                    $socket.Ttl = 1
                    $socket.Connect([Net.IPEndPoint]::new([Net.IPAddress]::Parse($dst),0))
                    $packetBytes = [byte[]](8,0,0,0,30,22,0,1)
                    if ($protocol -eq $echo) {
                        $pseudo = @()
                        if ($six) {
                            $packetBytes[0] = 128
                            $pseudo = $socket.LocalEndPoint.Address.GetAddressBytes() + $socket.RemoteEndPoint.Address.GetAddressBytes() + @(0,0,0,8,0,0,0,58)
                        }
                        $bytes = $pseudo + $packetBytes
                        $sum = 0
                        for ($i=0; $i -lt $bytes.Length; $i+=2) { $sum += 256 * $bytes[$i] + $bytes[$i+1] }
                        while ($sum -gt 65535) { $sum = ($sum -band 65535) + ($sum -shr 16) }
                        $packetBytes[2] = (65535 - $sum) -shr 8
                        $packetBytes[3] = (65535 - $sum) -band 255
                    }
                    for ($i=0; $i -lt 3; $i++) {
                        if ($socket.Send($packetBytes) -ne $packetBytes.Length) { throw 'Raw send failed' }
                        Start-Sleep -Milliseconds 100
                    }
                } finally { $socket.Dispose() }
            }
        }
        Wait-Snapshot '(?m)^WinDivert .*changed=[1-9]\d* .*lookup_errors=0 send_errors=0 icmp=3 icmpv6=3 other_ip=6\b'
        Write-Output 'PASS - outbound ICMP, ICMPv6 and protocol 253 on both IP families'
    } finally {
        if ($neighbor) { $neighbor | Remove-NetNeighbor -Confirm:$false }
        if ($address) { $address | Remove-NetIPAddress -Confirm:$false }
        Invoke-Client remove exe $testPath
        Wait-Snapshot '^running \w+ rules=0 tracked=0\b'
    }
}

function Test-Upgrade([string]$old, [string]$expectedHash, [string]$fromVersion) {
    if ((Get-FileHash -LiteralPath $old).Hash -ne $expectedHash) { throw 'Unexpected previous installer' }
    $proc = Start-Process -FilePath $old -ArgumentList '/install /quiet /norestart' -WindowStyle Hidden -PassThru -Wait
    if ($proc.ExitCode -or (Invoke-Client --version) -ne "windscp $fromVersion") { throw 'Previous installation failed' }
    $previousProduct = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.DisplayName -eq 'WinDSCP' -and $_.WindowsInstaller -eq 1 }).PSChildName
    if (!$previousProduct) { throw 'Previous MSI product missing' }
    Invoke-Client set exe WinDSCPUpgradeTest.exe 12 --include-children
    $saved = (Get-FileHash $config).Hash
    Invoke-Setup install
    if ((Invoke-Client --version) -ne "windscp $version" -or !(Test-SystemPath) -or (Get-FileHash $config).Hash -ne $saved) { throw 'Upgrade lost files, PATH or rules' }
    Wait-Snapshot '^running \w+ rules=5 '
    $entries = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.DisplayName -eq 'WinDSCP' -and $_.SystemComponent -ne 1 })
    if ($entries.Count -ne 1 -or $entries[0].DisplayVersion -ne $version) { throw 'Stale or missing uninstall entry' }
    if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$previousProduct") { throw 'Previous MSI product was not replaced' }
    Invoke-Setup uninstall
    if ((Test-Path $cli) -or (Test-SystemPath) -or (Get-Service WinDSCP -ErrorAction SilentlyContinue) -or (Get-FileHash $config).Hash -ne $saved) { throw 'Upgraded uninstall failed' }
    Write-Output "PASS - upgraded from v$fromVersion to v$version, one uninstall entry, preserved configuration and clean uninstall"
}
if ((Get-Service -Name WinDSCP -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $program) -or (Test-Path -LiteralPath $dataDir) -or (Test-SystemPath)) {
    throw 'This smoke test requires a clean machine without a previous installation.'
}
$null = New-Item -ItemType Directory -Path $folder
$installed = $false
$process = $null
$full = $false
$short = $false
$defaults = Join-Path $root 'default.toml'
$sample = Join-Path $program 'sample.toml'
$restore = $false
try {
    Invoke-Setup install
    $installed = $true
    if (![Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($setup[0].FullName)).Contains('NullsoftInst')) { throw 'Expected an NSIS installer' }
    $svc = Get-CimInstance Win32_Service -Filter "Name='WinDSCP'"
    if ($svc.Name -cne 'WinDSCP' -or $svc.DisplayName -cne 'WinDSCP' -or $svc.StartMode -ne 'Auto' -or $svc.StartName -ne 'LocalSystem' -or $svc.State -ne 'Running') { throw 'Service did not auto-start as LocalSystem' }
    if (!(Test-SystemPath)) { throw 'System PATH missing installation folder' }
    foreach ($name in 'default.toml','sample.toml') {
        $source = Join-Path $root $name
        $installedFile = Join-Path $program $name
        if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $installedFile).Hash) { throw "Template mismatch for $name" }
        Invoke-Client check $installedFile
    }
    Wait-Snapshot '^running \w+ rules=4 tracked=[0-4]\b'
    Wait-Snapshot '(?m)^WinDivert tcp=\d+ udp=\d+ .*lookup_errors=0 send_errors=0'
    foreach ($name in 'WinDivert.dll','WinDivert64.sys','WinDivert-LICENSE.txt') {
        if (!(Test-Path -LiteralPath (Join-Path $program $name) -PathType Leaf)) { throw "Missing $name" }
    }
    if (Get-ChildItem -LiteralPath $program -Recurse -File -Filter '*.zip') { throw 'Unexpected archive in installation directory' }
    $pin = Get-Content -LiteralPath (Join-Path $root 'installer\windivert.json') -Raw | ConvertFrom-Json
    $zip = Join-Path $root "dist\WinDivert-$($pin.version)-source.zip"
    if ((Get-FileHash -LiteralPath $zip).Hash -ne $pin.sourceSha256) { throw 'WinDivert source checksum mismatch' }
    Write-Output 'PASS - WinDivert source is a separate release asset'
    if ((Get-AuthenticodeSignature -FilePath (Join-Path $program 'WinDivert64.sys')).Status -ne 'Valid') { throw 'Invalid driver signature' }
    if ([IO.File]::ReadAllText($config) -cne [IO.File]::ReadAllText($defaults)) { throw 'Unexpected first-run rules' }
    $defaultList = @(Invoke-Client list)
    foreach ($name in 'wuauserv','DoSvc','UsoSvc','BITS') {
        if (@($defaultList -cmatch "^2\tService\t$name\t").Count -ne 1) { throw "Missing DSCP 2 for $name" }
    }
    if ((Invoke-Client path) -ne $config) { throw 'Unexpected configuration path' }
    if (!(Get-Acl -LiteralPath $dataDir).AreAccessRulesProtected) { throw 'ProgramData directory ACL is not protected' }
    Write-Output 'PASS: machine PATH, automatic LocalSystem service, four update rules, protected directory'
    # Prove import-sample reads the installed file, even when the working directory contains a different copy.
    $restore = $true
    $original = [IO.File]::ReadAllBytes($sample)
    try {
        [IO.File]::WriteAllLines($sample, [string[]]@('version = 1','rules = []'))
        Invoke-Client import-sample
    } finally {
        [IO.File]::WriteAllBytes($sample, $original)
    }
    Wait-Snapshot '^running \w+ rules=0 tracked=0'
    Restart-Service -Name WinDSCP -ErrorAction Stop
    Wait-Snapshot '^running \w+ rules=0 tracked=0'
    Write-Output 'PASS: external sample and preservation of an empty global configuration across restart'
    & cargo build --locked --example udp_probe --example family_probe --manifest-path (Join-Path $root 'Cargo.toml')
    if ($LASTEXITCODE) { throw 'Could not build UDP test program' }
    Copy-Item -LiteralPath (Join-Path $root 'target\debug\examples\udp_probe.exe') -Destination $probe
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $probe
    $psi.WindowStyle = 'Hidden'
    $psi.CreateNoWindow = $true
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($psi)
    if ($process.StandardOutput.ReadLine() -ne 'bound') { throw 'UDP socket was not ready before rule creation' }
    $match = "MATCHED pid=$($process.Id) dscp="
    $short = $true
    Invoke-Client set exe $probeName 2
    Wait-Snapshot ($match+'2 ')
    $process.StandardInput.WriteLine('send')
    Wait-Snapshot '(?m)^WinDivert tcp=0 udp=[1-9]\d* changed=[1-9]\d* .*lookup_errors=0 send_errors=0'
    $full = $true
    Invoke-Client set exe $probe 4
    Wait-Snapshot ($match+'4 ')
    Invoke-Client set exe $probe 8
    Wait-Snapshot ($match+'8 ')
    Invoke-Client remove exe $probe
    $full = $false
    Wait-Snapshot ($match+'2 ')
    Restart-Service -Name WinDSCP -ErrorAction Stop
    Wait-Snapshot ($match+'2 ')
    $process.StandardInput.WriteLine('send')
    Wait-Snapshot '(?m)^WinDivert tcp=0 udp=[1-9]\d* changed=[1-9]\d* .*lookup_errors=0 send_errors=0'
    $process.StandardInput.Close()
    if (!$process.WaitForExit(5000) -or $process.ExitCode) { throw 'UDP probe failed' }
    $process.Dispose()
    $process = [Diagnostics.Process]::Start($psi)
    if ($process.StandardOutput.ReadLine() -ne 'bound') { throw 'UDP probe restart failed' }
    Wait-Snapshot "MATCHED pid=$($process.Id) dscp=2 "
    Write-Output 'PASS - pre-existing UDP socket, packet marking after service restart, process restart'
    Invoke-Client remove exe $probeName
    $short = $false
    Wait-Snapshot '^running \w+ rules=0 tracked=0'
    if ($process.HasExited) {throw 'Target exited unexpectedly'}
    Write-Output 'PASS: filename, full path, hot edit, fallback, service restart, removal with target still running'
    Test-FamilyRules
    Test-RawRules
} finally {
    if ($process) {
        $process.StandardInput.Close()
        if (!$process.WaitForExit(5000)) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
    if ($installed) {
        if ($full) { & $cli remove exe $probe }
        if ($short) { & $cli remove exe $probeName }
        if ($restore) {
            Invoke-Client apply $defaults
            Wait-Snapshot '^running \w+ rules=4 tracked=[0-4]\b'
        }
        if (!$KeepInstalled) {
            Invoke-Setup uninstall
            if ((Get-Service -Name WinDSCP -ErrorAction SilentlyContinue) -or (Test-SystemPath) -or (Test-Path -LiteralPath $cli)) {throw 'Incomplete uninstall'}
            if (!(Test-Path -LiteralPath $config)) {throw 'Uninstall removed configuration'}
            Write-Output 'PASS: uninstalled service, program and PATH entry, preserved global config'
        }
    }
    if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe }
}
if (!$KeepInstalled -and $env:GITHUB_ACTIONS -eq 'true') {
    $legacy = Join-Path $folder 'legacy.exe'
    $url = 'https://github.com/R2xpdHRlcmluZyBDYW5hcnk/WinDSCP/releases/download/v0.1.5/windscp-0.1.5-x64-Setup.exe'
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $legacy
    Test-Upgrade $legacy 'bf8642533ff951cd616700503532934712d9bfcb77d321d4ce47f92b914788a9' '0.1.5'
    if ($PreviousSha256) {
        $previous = Join-Path $root "target\previous\$($setup[0].Name)"
        Test-Upgrade $previous $PreviousSha256 $version
    }
}
