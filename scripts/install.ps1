<#
.SYNOPSIS
    Install veil on Windows (downloads prebuilt veil-windows-x86_64.exe from GitHub Releases).
.EXAMPLE
    irm https://raw.githubusercontent.com/sandeeps026/veil/main/scripts/install.ps1 | iex
#>
param(
    [string]$Repo = $(if ($env:VEIL_REPO) { $env:VEIL_REPO } else { "sandeeps026/veil" }),
    [string]$Version = $(if ($env:VEIL_VERSION) { $env:VEIL_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:VEIL_INSTALL_DIR) { $env:VEIL_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "veil\bin" })
)

$ErrorActionPreference = "Stop"

$Asset = "veil-windows-x86_64.exe"
Get-Command gh -ErrorAction Stop | Out-Null
if ($Version -eq 'latest') {
    $Version = gh release view --repo $Repo --json tagName --jq .tagName
    if ($LASTEXITCODE -ne 0) { throw 'Could not determine the latest release' }
}
if ($Version -notmatch '^v\d+\.\d+\.\d+$') { throw 'Expected vMAJOR.MINOR.PATCH' }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$OutFile = Join-Path $InstallDir 'veil.exe'
$Stage = Join-Path $InstallDir ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Stage | Out-Null
$Candidate = Join-Path $Stage $Asset
try {
    gh release download $Version --repo $Repo --pattern $Asset --dir $Stage
    if ($LASTEXITCODE -ne 0) { throw 'Release download failed' }
    gh attestation verify $Candidate --repo $Repo --signer-workflow "$Repo/.github/workflows/release.yml" --source-ref "refs/tags/$Version" --deny-self-hosted-runners
    if ($LASTEXITCODE -ne 0) { throw 'Release provenance verification failed' }
    if (Test-Path -LiteralPath $OutFile) {
        [IO.File]::Replace($Candidate, $OutFile, $null)
    } else {
        Move-Item -LiteralPath $Candidate -Destination $OutFile
    }
} finally {
    if (Test-Path -LiteralPath $Candidate) { Remove-Item -LiteralPath $Candidate }
    Remove-Item -LiteralPath $Stage
}

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath -or -not ($UserPath.Split(';') -contains $InstallDir)) {
    $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Added $InstallDir to your User PATH (restart terminal for other shells)."
}

Write-Host "Installed veil to $OutFile"
Write-Host "Verify with: veil demo; veil check"
