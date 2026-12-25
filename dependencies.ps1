#Requires -Version 5.1
# Keep all downloads outside the source tree tracked by git.
function Get-VerifiedArchive([string]$Name, [string]$Uri, [string]$Sha256) {
    $dir = Join-Path $PSScriptRoot 'target\downloads'
    $null = New-Item -ItemType Directory -Force -Path $dir
    $file = Join-Path $dir $Name
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
        $tmp = "$file.$([guid]::NewGuid()).tmp"
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $tmp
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
