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
$Url = if ($Version -eq "latest") {
    "https://github.com/$Repo/releases/latest/download/$Asset"
} else {
    "https://github.com/$Repo/releases/download/$Version/$Asset"
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$OutFile = Join-Path $InstallDir "veil.exe"
Write-Host "Downloading $Url..."
Invoke-WebRequest -Uri $Url -OutFile $OutFile

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath -or -not ($UserPath.Split(';') -contains $InstallDir)) {
    $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    $env:Path = "$env:Path;$InstallDir"
    Write-Host "Added $InstallDir to your User PATH (restart terminal for other shells)."
}

Write-Host "Installed veil to $OutFile"
Write-Host "Verify with: veil demo; veil check"
