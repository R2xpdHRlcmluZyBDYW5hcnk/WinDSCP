#Requires -Version 5.1
# Keep all downloads outside the source tree tracked by git.
function Get-VerifiedArchive([string]$Name, [string]$Uri, [string]$Sha256, [string[]]$Mirrors = @()) {
    $dir = Join-Path $PSScriptRoot 'target\downloads'
    $null = New-Item -ItemType Directory -Force -Path $dir
    $file = Join-Path $dir $Name
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
        $tmp = "$file.$([guid]::NewGuid()).tmp"
        try {
            if ($Mirrors.Count) {
                # SourceForge can serve an HTML download page instead of the installer.
                foreach ($url in @($Uri) + $Mirrors) {
                    & curl.exe -q -fsSL --connect-timeout 12 --max-time 60 --proto '=https' --proto-redir '=https' --output $tmp $url
                    if (!$LASTEXITCODE -and (Get-FileHash -LiteralPath $tmp).Hash -eq $Sha256) { break }
                }
            } else {
                Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $tmp
            }
            if ((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash -ne $Sha256) {
                throw "SHA-256 mismatch for $Name"
            }
            Move-Item -LiteralPath $tmp -Destination $file
        } finally {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp }
        }
    }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $Sha256) {
        throw "Cached SHA-256 mismatch for $Name"
    }
    return $file
}
