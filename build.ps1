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
        throw "Expected a native $Architecture PE file at $Path. Check the Rust host toolchain and payload architecture."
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
    $nsisVersion = '3.12'
    $nsisHash = '3BC2B06253A7E4957111BE152AC6A536E0C7478A706E19DA814038DB5D706495'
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
    Invoke-BuildStep $wix @('build','installer\Product.wxs','-arch',$Architecture,'-d',"Version=$version",'-d',"WinDivertDir=$vendor",'-intermediateFolder','target\installer\product','-pdbtype','none','-o','target\installer\WinDSCP.msi')
    # Use the pinned compiler locally. The NSIS stub runs under WOW64, the MSI payload is native x64.
    $archiveName = "nsis-$nsisVersion-setup.exe"
    $mirrorPath = "project/nsis/NSIS%203/$nsisVersion/$archiveName"
    $archive = Get-VerifiedArchive $archiveName "https://sourceforge.net/projects/nsis/files/NSIS%203/$nsisVersion/$archiveName/download" $nsisHash -Mirrors @(
        "https://downloads.sourceforge.net/$mirrorPath",
        "https://master.dl.sourceforge.net/$($mirrorPath)?viasf=1"
    )
    $nsis = Join-Path $PSScriptRoot "target\tools\nsis-$nsisVersion"
    Invoke-BuildStep '7z.exe' @('x', $archive, "-o$nsis", '-y', '-bso0')
    Invoke-BuildStep (Join-Path $nsis 'makensis.exe') @('/V2','/WX','/INPUTCHARSET','UTF8',"/DVERSION=$version",'/DARCH=x64', 'installer\setup.nsi')
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path $outFile).Path)
    if (![Text.Encoding]::ASCII.GetString($bytes).Contains('NullsoftInst')) { throw 'Missing NSIS header' }
    $digest = (Get-FileHash -LiteralPath $outFile -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $([IO.Path]::GetFileName($outFile))" | Set-Content -LiteralPath "$outFile.sha256" -Encoding ascii
    Get-Item -LiteralPath $outFile
} finally {
    Pop-Location
}
