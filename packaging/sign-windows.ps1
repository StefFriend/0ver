# Signs Windows executables with the code signing certificate available on
# this machine (Certum SimplySign virtual card), adds an RFC 3161 timestamp,
# verifies the result and writes them, with the same file names, into OutDir.
#
# Runs on the self-hosted runner labelled "codesign". The runner's .env file
# must define CODESIGN_SHA1 (certificate thumbprint) and may define SIGNTOOL
# (full path to signtool.exe).
param(
    [Parameter(Mandatory = $true)] [string[]] $Files,
    [Parameter(Mandatory = $true)] [string]   $OutDir,
    [string] $Description = "0ver",                              # shown by the Windows UAC prompt
    [string] $Url = "https://github.com/StefFriend/0ver"
)
$ErrorActionPreference = 'Stop'

if (-not $env:CODESIGN_SHA1) {
    throw "CODESIGN_SHA1 is not set: add it to the .env file in the runner folder."
}

$signtool = $env:SIGNTOOL
if (-not $signtool) {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $signtool = $cmd.Source
    } else {
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -like '*\x64\*' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
}
if (-not $signtool) { throw "signtool.exe not found: install the Windows SDK Signing Tools." }
Write-Host "signtool: $signtool"

# OutDir starts empty: a persistent runner may still hold files of an earlier run
if (Test-Path -LiteralPath $OutDir) { Remove-Item -Recurse -Force -LiteralPath $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null
$out = (Resolve-Path -LiteralPath $OutDir).Path

foreach ($file in $Files) {
    if (-not (Test-Path -LiteralPath $file)) { throw "File to sign not found: $file" }
    $dest = Join-Path $out (Split-Path $file -Leaf)
    Copy-Item -LiteralPath $file -Destination $dest

    $ok = $false
    for ($i = 1; $i -le 3 -and -not $ok; $i++) {
        & $signtool sign /sha1 $env:CODESIGN_SHA1 /fd sha256 /tr http://time.certum.pl /td sha256 /d $Description /du $Url /v $dest
        if ($LASTEXITCODE -eq 0) { $ok = $true } else { Write-Host "signtool sign failed (attempt $i), retrying..."; Start-Sleep -Seconds 10 }
    }
    if (-not $ok) { throw "signtool sign failed for $file (is SimplySign Desktop open and logged in?)" }

    & $signtool verify /pa /v $dest
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $file" }

    $signature = Get-AuthenticodeSignature -LiteralPath $dest
    if (-not $signature.TimeStamperCertificate) { throw "The signature of $file has no timestamp" }
    Write-Host "Signed by: $($signature.SignerCertificate.Subject)"
    Write-Host "Signed file: $dest"
}
