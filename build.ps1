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
    $pin = Get-Content -LiteralPath 'installer\windivert.json' -Raw | ConvertFrom-Json
    $divertVersion = $pin.version
    if ($divertVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw 'Invalid WinDivert version' }
    $binaryName = "WinDivert-$divertVersion-A.zip"
    $sourceName = "WinDivert-$divertVersion-source.zip"
    $divert = Get-VerifiedArchive $binaryName "https://github.com/basil00/WinDivert/releases/download/v$divertVersion/$binaryName" $pin.binarySha256
    $source = Get-VerifiedArchive $sourceName "https://codeload.github.com/basil00/WinDivert/zip/refs/tags/v$divertVersion" $pin.sourceSha256
    Expand-Archive -LiteralPath $divert -DestinationPath 'target\vendor' -Force
    $vendor = "target\vendor\WinDivert-$divertVersion-A"
    if ((Get-Content -LiteralPath "$vendor\VERSION" -Raw).Trim() -ne $divertVersion) { throw 'WinDivert binary version mismatch' }
    $driver = Join-Path $vendor 'x64\WinDivert64.sys'
    Test-BinaryArchitecture $driver
    Test-BinaryArchitecture (Join-Path $vendor 'x64\WinDivert.dll')
    if ((Get-AuthenticodeSignature -FilePath $driver).Status -ne 'Valid') { throw 'WinDivert driver signature is invalid' }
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
    Copy-Item -LiteralPath $source -Destination "dist\$sourceName" -Force
    $wixDir = Join-Path $PSScriptRoot "target\tools\wix-$wixVersion"
    $wix = Join-Path $wixDir 'wix.exe'
    if (!(Test-Path -LiteralPath $wix)) {
        Invoke-BuildStep dotnet @('tool','install','wix','--version',$wixVersion,'--tool-path',$wixDir)
    }
    $env:DOTNET_ROLL_FORWARD='Major'
    if (!(Test-Path -LiteralPath ".wix\extensions\$extension\$wixVersion\wixext5\$extension.dll")) {
        Invoke-BuildStep $wix @('extension','add',"$extension/$wixVersion")
    }
    Invoke-BuildStep $wix @('build','installer\Product.wxs','-arch',$Architecture,'-d',"Version=$version",'-d',"WinDivertDir=$vendor",'-intermediateFolder','target\installer\product','-pdbtype','none','-o','target\installer\WinDSCP.msi')
    Invoke-BuildStep $wix @('build','installer\Bundle.wxs','-arch',$Architecture,'-d',"Version=$version",'-ext',$extension,'-intermediateFolder','target\installer\bundle','-pdbtype','none','-o',$outFile)
    Test-BinaryArchitecture $outFile
    $digest = (Get-FileHash -LiteralPath $outFile -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $([IO.Path]::GetFileName($outFile))" | Set-Content -LiteralPath "$outFile.sha256" -Encoding ascii
    Get-Item -LiteralPath $outFile
} finally {
    Pop-Location
}
