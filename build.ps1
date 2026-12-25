#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Invoke-BuildStep {
    param([string] $Program, [string[]] $Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}
Push-Location -LiteralPath $PSScriptRoot
try {
    $version = (Get-Content -LiteralPath 'Cargo.toml' | Select-String '^version = "(\d+\.\d+\.\d+)"$').Matches[0].Groups[1].Value
    $wixVersion = '5.0.2'
    $extension = 'WixToolset.BootstrapperApplications.wixext'
    $outFile = "dist\windscp-$version-x64-Setup.exe"
    Invoke-BuildStep cargo @('build','--locked','--release')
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
    Invoke-BuildStep $wix @('build','installer\Product.wxs','-arch','x64','-d',"Version=$version",'-intermediateFolder','target\installer\product','-pdbtype','none','-o','target\installer\WinDSCP.msi')
    Invoke-BuildStep $wix @('build','installer\Bundle.wxs','-arch','x64','-d',"Version=$version",'-ext',$extension,'-intermediateFolder','target\installer\bundle','-pdbtype','none','-o',$outFile)
    $digest = (Get-FileHash -LiteralPath $outFile -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $([IO.Path]::GetFileName($outFile))" | Set-Content -LiteralPath "$outFile.sha256" -Encoding ascii
    Get-Item -LiteralPath $outFile
} finally {
    Pop-Location
}
