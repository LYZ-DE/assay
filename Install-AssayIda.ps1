[CmdletBinding()]
param(
    [string]$IdaUserDir,
    [string]$DataDir,
    [string]$IdaPython,
    [switch]$WithWasm
)

$ErrorActionPreference = 'Stop'
if ($WithWasm -and -not $IdaPython) {
    throw '-WithWasm requires -IdaPython pointing to the python.exe used by IDA.'
}
if (-not $IdaUserDir) {
    $IdaUserDir = if ($env:IDAUSR) {
        ($env:IDAUSR -split ';', 2)[0]
    } else {
        Join-Path $env:APPDATA 'Hex-Rays\IDA Pro'
    }
}
$IdaUserDir = [IO.Path]::GetFullPath($IdaUserDir)
$pluginDir = Join-Path $IdaUserDir 'plugins'
$pythonPackage = Join-Path $IdaUserDir 'python\assay'
$settingsPath = Join-Path $pythonPackage '_installation.json'
$distribution = Test-Path -LiteralPath (Join-Path $PSScriptRoot 'Assay-Distribution.json') -PathType Leaf
if ($distribution -and -not $DataDir -and (Test-Path -LiteralPath $settingsPath -PathType Leaf)) {
    $settings = Get-Content -LiteralPath $settingsPath -Raw -Encoding utf8
    $null = $settings | ConvertFrom-Json
} else {
    if (-not $DataDir) {
        $localData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE 'AppData\Local' }
        $DataDir = if ($distribution) { Join-Path $localData 'Assay' } else { $PSScriptRoot }
    }
    $DataDir = [IO.Path]::GetFullPath($DataDir)
    $settings = @{
        case_dir = Join-Path $DataDir 'cases'
        angr_python = Join-Path $DataDir '.angr-runtime\Scripts\python.exe'
    } | ConvertTo-Json -Compress
}

if ($IdaPython) {
    $python = (Resolve-Path -LiteralPath $IdaPython).Path
    & $python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 'Assay requires Python 3.11 or later.')"
    if ($LASTEXITCODE -ne 0) { throw 'Could not validate the IDA Python interpreter.' }
    $dependencies = @('unicorn>=2.1.2,<3')
    if ($WithWasm) {
        $dependencies += @('-r', (Join-Path $PSScriptRoot 'requirements-wasm.txt'))
    }
    & $python -m pip --disable-pip-version-check install --only-binary=:all: @dependencies | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Could not install dependencies in the specified IDA Python interpreter.' }
}

New-Item -ItemType Directory -Path $pluginDir, $pythonPackage -Force | Out-Null

# Copy every module in the package so a new file cannot be left behind by a stale list.
$sourcePackage = Join-Path $PSScriptRoot 'assay'
$modules = Get-ChildItem -LiteralPath $sourcePackage -File -Filter '*.py'
if (-not $modules) {
    throw "No Python modules found in $sourcePackage"
}
foreach ($module in $modules) {
    Copy-Item -LiteralPath $module.FullName -Destination $pythonPackage
}
[IO.File]::WriteAllText($settingsPath, $settings)
$pluginPath = Join-Path $pluginDir 'assay_ida.py'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ida_plugin\assay_ida.py') -Destination $pluginPath
Write-Output $pluginPath
