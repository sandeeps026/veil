param(
    [string]$Binary = "target\release\veil.exe",
    [string]$Output = "target\release\Veil-Setup.exe"
)
$ErrorActionPreference = "Stop"
$env:VEIL_RELEASE = (Resolve-Path -LiteralPath $Binary).Path
$TestExe = Join-Path (Split-Path $env:VEIL_RELEASE -Parent) "veil-installer-tests.exe"
rustc --edition=2021 --test scripts/windows_setup.rs -o $TestExe
if ($LASTEXITCODE -ne 0) { throw "Installer test compilation failed" }
& $TestExe
if ($LASTEXITCODE -ne 0) { throw "Installer test failed" }
rustc --edition=2021 -C opt-level=s -C strip=symbols scripts/windows_setup.rs -o $Output
if ($LASTEXITCODE -ne 0) { throw "Installer packaging failed" }
Write-Output "Built $Output"
