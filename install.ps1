# Aegis Vault — Windows 11 Installer (Native GUI + CLI, SHA-256 verified)
# Usage: irm https://raw.githubusercontent.com/JelacicBan/aegis-vault/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = "JelacicBan/aegis-vault"
$GuiAsset = "aegis-vault-gui-windows-x86_64.exe"
$CliAsset = "aegis-vault-windows-x86_64.exe"
$BaseUrl = "https://github.com/$Repo/releases/latest/download"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\aegis-vault"
$TargetGui = Join-Path $InstallDir "aegis-vault-gui.exe"
$TargetCli = Join-Path $InstallDir "aegis-vault.exe"

Write-Host "Installing Aegis Vault (Desktop GUI + CLI) for Windows 11..." -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aegis-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

function Download-And-Verify {
    param(
        [string]$AssetName,
        [string]$DestPath,
        [string]$SumsPath
    )
    $TmpFile = Join-Path $TempDir $AssetName
    Write-Host "Downloading $AssetName..."
    Invoke-WebRequest -Uri "$BaseUrl/$AssetName" -OutFile $TmpFile -UseBasicParsing

    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match "\s+$AssetName$" } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Could not find $AssetName in SHA256SUMS.txt — aborting installation."
    }
    $ExpectedHash = ($ExpectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $ActualHash = (Get-FileHash -Path $TmpFile -Algorithm SHA256).Hash.ToLowerInvariant()

    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 mismatch for $AssetName! Expected $ExpectedHash, got $ActualHash. Installation aborted."
    }
    Write-Host "SHA-256 verified ($AssetName): $ActualHash" -ForegroundColor Green
    Move-Item -Force -Path $TmpFile -Destination $DestPath
}

try {
    $TmpSums = Join-Path $TempDir "SHA256SUMS.txt"
    Write-Host "Downloading SHA256SUMS.txt from GitHub Releases..."
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $TmpSums -UseBasicParsing

    Download-And-Verify -AssetName $GuiAsset -DestPath $TargetGui -SumsPath $TmpSums
    Download-And-Verify -AssetName $CliAsset -DestPath $TargetCli -SumsPath $TmpSums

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

    # Create Start Menu & Desktop shortcuts pointing to the clean native Desktop GUI
    try {
        $Shell = New-Object -ComObject WScript.Shell
        $StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
        $StartShortcut = $Shell.CreateShortcut((Join-Path $StartMenuDir "Aegis Vault.lnk"))
        $StartShortcut.TargetPath = $TargetGui
        $StartShortcut.WorkingDirectory = $env:USERPROFILE
        $StartShortcut.Description = "Aegis Vault — Offline Zero-Knowledge Password Manager"
        $StartShortcut.Save()
        Write-Host "Created Start Menu shortcut: Aegis Vault (Desktop GUI)" -ForegroundColor Green

        $DesktopDir = [Environment]::GetFolderPath("Desktop")
        if ($DesktopDir) {
            $DeskShortcut = $Shell.CreateShortcut((Join-Path $DesktopDir "Aegis Vault.lnk"))
            $DeskShortcut.TargetPath = $TargetGui
            $DeskShortcut.WorkingDirectory = $env:USERPROFILE
            $DeskShortcut.Description = "Aegis Vault — Offline Zero-Knowledge Password Manager"
            $DeskShortcut.Save()
            Write-Host "Created Desktop shortcut: Aegis Vault" -ForegroundColor Green
        }
    } catch {
        Write-Host "Note: Could not create shortcuts (optional)." -ForegroundColor Yellow
    }

    Write-Host ""
    Write-Host "Aegis Vault installed successfully!" -ForegroundColor Green
    Write-Host "  Desktop GUI: Click 'Aegis Vault' on your Desktop / Start Menu, or run: aegis-vault-gui" -ForegroundColor Cyan
    Write-Host "  CLI / TUI:   Run 'aegis-vault' in PowerShell" -ForegroundColor Cyan
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TempDir
}
