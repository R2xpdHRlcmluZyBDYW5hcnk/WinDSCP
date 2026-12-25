#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('x64')]
    [string]$Architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Invoke-BuildStep {
    param([string] $Program, [string[]] $Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}
function Test-BinaryArchitecture([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).Path)
    $pe = [BitConverter]::ToInt32($bytes, 0x3c)
    $machine = [BitConverter]::ToUInt16($bytes, $pe + 4)
    $expected = 0x8664
    if ([BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550 -or $machine -ne $expected) {
        throw "Expected a native $Architecture PE file at $Path. Check the Rust host toolchain and WiX architecture."
    }
}
Push-Location -LiteralPath $PSScriptRoot
try {
    . .\dependencies.ps1
    $divert = Get-VerifiedArchive 'WinDivert-2.2.2-A.zip' 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15'
    $source = Get-VerifiedArchive 'WinDivert-source.zip' 'https://codeload.github.com/basil00/WinDivert/zip/refs/tags/v2.2.2' '65EC79C9E6AFA99F648A3F4D1F6DB794640B40D0B65BD438770EA503EE14ECB7'
    Expand-Archive -LiteralPath $divert -DestinationPath 'target\vendor' -Force
    $vendor = 'target\vendor\WinDivert-2.2.2-A'
    $driver = Join-Path $vendor 'x64\WinDivert64.sys'
    Test-BinaryArchitecture $driver
    Test-BinaryArchitecture (Join-Path $vendor 'x64\WinDivert.dll')
    if ((Get-AuthenticodeSignature -FilePath $driver).Status -ne 'Valid') { throw 'WinDivert driver signature is invalid' }
    Copy-Item -LiteralPath $source -Destination 'target\vendor\WinDivert-source.zip' -Force
    $version = (Get-Content -LiteralPath 'Cargo.toml' | Select-String '^version = "(\d+\.\d+\.\d+)"$').Matches[0].Groups[1].Value
    $wixVersion = '5.0.2'
    $extension = 'WixToolset.BootstrapperApplications.wixext'
    $Architecture = $Architecture.ToLowerInvariant()
    $outFile = "dist\windscp-$version-$Architecture-Setup.exe"
    Invoke-BuildStep cargo @('build','--locked','--release')
    Test-BinaryArchitecture '.\target\release\windscp.exe'
    Invoke-BuildStep '.\target\release\windscp.exe' @('check','default.toml')
    Invoke-BuildStep '.\target\release\windscp.exe' @('check','sample.toml')
    $null = New-Item -ItemType Directory -Force -Path 'target\installer','dist'
    Copy-Item -LiteralPath 'LICENSE' -Destination 'dist\LICENSE' -Force
    $wixDir = Join-Path $PSScriptRoot "target\tools\wix-$wixVersion"
    $wix = Join-Path $wixDir 'wix.exe'
    if (!(Test-Path -LiteralPath $wix)) {
        Invoke-BuildStep dotnet @('tool','install','wix','--version',$wixVersion,'--tool-path',$wixDir)
    }
    $env:DOTNET_ROLL_FORWARD='Major'
    if (!(Test-Path -LiteralPath ".wix\extensions\$extension\$wixVersion\wixext5\$extension.dll")) {
        Invoke-BuildStep $wix @('extension','add',"$extension/$wixVersion")
    }
    Invoke-BuildStep $wix @('build','installer\Product.wxs','-arch',$Architecture,'-d',"Version=$version",'-intermediateFolder','target\installer\product','-pdbtype','none','-o','target\installer\WinDSCP.msi')
    Invoke-BuildStep $wix @('build','installer\Bundle.wxs','-arch',$Architecture,'-d',"Version=$version",'-ext',$extension,'-intermediateFolder','target\installer\bundle','-pdbtype','none','-o',$outFile)
    Test-BinaryArchitecture $outFile
    $digest = (Get-FileHash -LiteralPath $outFile -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $([IO.Path]::GetFileName($outFile))" | Set-Content -LiteralPath "$outFile.sha256" -Encoding ascii
    Get-Item -LiteralPath $outFile
} finally {
    Pop-Location
}
