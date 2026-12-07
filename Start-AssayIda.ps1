[CmdletBinding()]
param(
    [string]$IdaHome,
    [string]$InputFile,
    [switch]$PrepareOnly
)

$ErrorActionPreference = 'Stop'
if (-not $IdaHome) {
    $IdaHome = $env:IDADIR
}
if (-not $IdaHome) {
    $candidates = foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($root) {
            Get-ChildItem -LiteralPath $root -Directory -Filter 'IDA*' -ErrorAction SilentlyContinue |
                Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'ida.exe') -PathType Leaf }
        }
    }
    if ($candidates -and @($candidates).Count -eq 1) {
        $IdaHome = @($candidates)[0].FullName
    }
}
if (-not $IdaHome) {
    throw 'Pass -IdaHome or set IDADIR to the IDA installation directory that contains ida.exe.'
}
$ida = Join-Path $IdaHome 'ida.exe'
if (-not (Test-Path -LiteralPath $ida -PathType Leaf)) {
    throw "ida.exe not found in $IdaHome"
}

$profileDir = Join-Path $PSScriptRoot '.ida-user'
& (Join-Path $PSScriptRoot 'Install-AssayIda.ps1') -IdaUserDir $profileDir | Out-Null
if ($PrepareOnly) {
    $profileDir
    return
}

$previousProfile = $env:IDAUSR
try {
    $env:IDAUSR = $profileDir
    if ($InputFile) {
        & $ida (Resolve-Path -LiteralPath $InputFile).Path
    } else {
        & $ida
    }
} finally {
    $env:IDAUSR = $previousProfile
}
