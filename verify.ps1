#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$prior = $env:RUSTUP_TOOLCHAIN
Push-Location -LiteralPath $PSScriptRoot
try {
    . .\dependencies.ps1
    $version = '0.2026.12.20.7c69201'
    $zip = Get-VerifiedArchive 'verus-x64.zip' "https://github.com/verus-lang/verus/releases/download/release/$version/verus-$version-x86-win.zip" '0373944E284447ED43AD71D5D8BAB454914E15152028D66A828D4F186F9B4A98'
    Expand-Archive -LiteralPath $zip -DestinationPath 'target\verus' -Force
    $verus = '.\target\verus\verus-x86-win\verus.exe'
    $env:RUSTUP_TOOLCHAIN = '1.100.1-x86_64-pc-windows-msvc'
    rustup toolchain install $env:RUSTUP_TOOLCHAIN --profile minimal --no-self-update
    if ($LASTEXITCODE) { throw 'Verus Rust toolchain unavailable' }

    $source = [IO.File]::ReadAllText((Resolve-Path '.\src\mark.rs').Path)
    function Test-RejectedMutation([string]$Name, [string]$Before, [string]$After) {
        $bad = $source.Replace($Before, $After)
        if ($source -ceq $bad) { throw "Negative control could not mutate $Name" }
        $mutant = Join-Path $PSScriptRoot 'target\verus\negative.rs'
        [IO.File]::WriteAllText($mutant, $bad, [Text.UTF8Encoding]::new($false))
        $ErrorActionPreference = 'Continue'
        $negative = & $verus --crate-type lib --edition 2024 $mutant 2>&1 | Out-String
        $ErrorActionPreference = 'Stop'
        if (!$LASTEXITCODE -or $negative -notmatch 'postcondition not satisfied') { throw "Invalid negative control. $negative" }
        Write-Output "PASS - Verus rejected the $Name mutation"
    }
    Test-RejectedMutation 'ECN' 'old_word & 0xff03)' 'old_word & 0xff00)'
    Test-RejectedMutation 'inheritance' 'if direct && (!ancestor || recursive) {' 'if direct {'
    Test-RejectedMutation 'parent lifetime' 'start < birth && (exit == 0 || birth <= exit)' 'start < birth && (exit == 0 || birth >= exit)'
    Test-RejectedMutation 'raw flow ownership' 'if pid <= 4 || !identified {' 'if pid <= 4 {'
    Test-RejectedMutation 'reinjection' '    pid == 4 && same_key' '    pid == 4 && !same_key'
    $result = & $verus --crate-type lib --edition 2024 .\src\mark.rs | Out-String
    Write-Output $result
    if ($LASTEXITCODE -or $result -notmatch '([0-9]+) verified, 0 errors' -or [int]$Matches[1] -lt 12) {
        throw 'Verus did not verify all expected obligations'
    }
} finally {
    $env:RUSTUP_TOOLCHAIN = $prior
    Pop-Location
}
