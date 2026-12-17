# Aegis Vault — Windows 11 Installer (SHA-256 verified)
# Usage: irm https://raw.githubusercontent.com/JelacicBan/aegis-vault/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = "JelacicBan/aegis-vault"
$AssetName = "aegis-vault-windows-x86_64.exe"
$BaseUrl = "https://github.com/$Repo/releases/latest/download"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\aegis-vault"
$TargetExe = Join-Path $InstallDir "aegis-vault.exe"

Write-Host "Installing Aegis Vault for Windows 11..." -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aegis-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    $TmpExe = Join-Path $TempDir $AssetName
    $TmpSums = Join-Path $TempDir "SHA256SUMS.txt"

    Write-Host "Downloading $AssetName and SHA256SUMS.txt from GitHub Releases..."
    Invoke-WebRequest -Uri "$BaseUrl/$AssetName" -OutFile $TmpExe -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $TmpSums -UseBasicParsing

    $ExpectedLine = Get-Content $TmpSums | Where-Object { $_ -match $AssetName } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Could not find $AssetName in SHA256SUMS.txt — aborting installation."
    }
    $ExpectedHash = ($ExpectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $ActualHash = (Get-FileHash -Path $TmpExe -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 mismatch! Expected $ExpectedHash, got $ActualHash. Installation aborted."
    }
    Write-Host "SHA-256 verified: $ActualHash" -ForegroundColor Green

    Move-Item -Force -Path $TmpExe -Destination $TargetExe

    # Add install directory to current user's PATH if missing
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $PathEntries = $UserPath -split ';' | Where-Object { $_ -ne "" }
    if ($PathEntries -notcontains $InstallDir) {
        $NewPath = ($PathEntries + $InstallDir) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your User PATH." -ForegroundColor Green
    }

    # Create a Start Menu shortcut for one-click launch
    try {
        $StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
        $ShortcutPath = Join-Path $StartMenuDir "Aegis Vault.lnk"
        $Shell = New-Object -ComObject WScript.Shell
        $Shortcut = $Shell.CreateShortcut($ShortcutPath)
        $Shortcut.TargetPath = $TargetExe
        $Shortcut.WorkingDirectory = $env:USERPROFILE
        $Shortcut.Description = "Aegis Vault — Offline Zero-Knowledge Password Manager"
        $Shortcut.Save()
        Write-Host "Created Start Menu shortcut: Aegis Vault" -ForegroundColor Green
    } catch {
        Write-Host "Note: Could not create Start Menu shortcut (optional)." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "Aegis Vault installed successfully!" -ForegroundColor Green
    Write-Host "  Launch from Start Menu ('Aegis Vault') or open a new terminal and run:"
    Write-Host "    aegis-vault" -ForegroundColor Cyan
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TempDir
}
