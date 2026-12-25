//! Strictly Opt-In, SHA-256-Verified In-App Updater for Aegis Vault.
//!
//! Security properties:
//! - **Zero automatic network calls**: Only runs when the user explicitly clicks
//!   "Check for Updates" / "Install Update" inside Settings.
//! - **`WebView` stays completely offline** (`connect-src 'none'`); TLS requests
//!   run exclusively inside Rust via `ureq` + `rustls` (`ring`).
//! - **Strict host allowlist**: Only `https://api.github.com/repos/JelacicBan/aegis-vault/...`
//!   and official GitHub release download URLs (`https://github.com/JelacicBan/aegis-vault/releases/...`)
//!   are accepted.
//! - **Mandatory SHA-256 verification**: Downloads `SHA256SUMS.txt` from the same
//!   GitHub Release and verifies the downloaded installer byte-for-byte in constant
//!   time (`subtle::ConstantTimeEq`) before launching it. If the hash does not match,
//!   the file is deleted immediately and never executed.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const REPO_API_LATEST: &str = "https://api.github.com/repos/JelacicBan/aegis-vault/releases/latest";
const ALLOWED_RELEASE_PREFIX: &str = "https://github.com/JelacicBan/aegis-vault/releases/download/";
const MAX_SUMS_BYTES: u64 = 64 * 1024;
const MAX_INSTALLER_BYTES: u64 = 128 * 1024 * 1024;

#[cfg(target_os = "windows")]
const TARGET_ASSET_NAME: &str = "AegisVault-x64-setup.exe";
#[cfg(target_os = "macos")]
const TARGET_ASSET_NAME: &str = "AegisVault-universal.dmg";
#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const TARGET_ASSET_NAME: &str = "aegis-vault-gui-linux-x86_64";

#[derive(Serialize)]
pub struct UpdateCheckDto {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub release_notes: String,
    pub published_at: String,
    pub asset_name: String,
    pub asset_url: Option<String>,
    pub sha256sums_url: Option<String>,
}

#[derive(Serialize)]
pub struct UpdateInstallDto {
    pub verified_sha256: String,
    pub installer_path: String,
    pub launched_installer: bool,
    pub message: String,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

fn build_tls_agent(timeout_secs: u64) -> ureq::Agent {
    let tls_cfg = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls_cfg)
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .user_agent(concat!("AegisVault/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// Parses a `SemVer` string like `"v1.1.0"` or `"1.0.2"` into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let core = clean.split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` iff `latest` is strictly newer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

/// Validates that a release download URL belongs strictly to our GitHub repo over HTTPS.
fn validate_release_url(url: &str) -> Result<(), String> {
    if !url.starts_with(ALLOWED_RELEASE_PREFIX) {
        return Err(
            "Sicherheitsblockade: Ungültige Update-URL (nur offizielle GitHub-Releases erlaubt)."
                .to_owned(),
        );
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Ungültige Zeichen in Update-URL.".to_owned());
    }
    Ok(())
}

/// Extracts the 32-byte SHA-256 digest for `target_filename` from a `SHA256SUMS.txt` body.
pub fn parse_sha256_for_asset(sums_body: &str, target_filename: &str) -> Result<[u8; 32], String> {
    for line in sums_body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hex_digest) = parts.next() else {
            continue;
        };
        let Some(filename) = parts.next() else {
            continue;
        };
        let clean_name = filename.trim_start_matches('*');
        if clean_name == target_filename {
            let decoded = HEXLOWER
                .decode(hex_digest.to_ascii_lowercase().as_bytes())
                .map_err(|_| "Ungültige SHA-256-Prüfsumme in SHA256SUMS.txt.".to_owned())?;
            if decoded.len() != 32 {
                return Err("SHA-256-Prüfsumme hat nicht exakt 32 Bytes.".to_owned());
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            return Ok(out);
        }
    }
    Err(format!(
        "Keine SHA-256-Prüfsumme für '{target_filename}' in SHA256SUMS.txt gefunden."
    ))
}

/// Queries GitHub Releases API once (strictly opt-in) to check if a newer version exists.
pub fn check_latest_release() -> Result<UpdateCheckDto, String> {
    let agent = build_tls_agent(12);
    let mut resp = agent
        .get(REPO_API_LATEST)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("Update-Prüfung fehlgeschlagen (Offline?): {e}"))?;

    let body_str = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("Update-Antwort konnte nicht gelesen werden: {e}"))?;

    let release: GitHubRelease = serde_json::from_str(&body_str)
        .map_err(|e| format!("Ungültige GitHub-Release-Antwort: {e}"))?;

    let current = env!("CARGO_PKG_VERSION").to_owned();
    let latest_clean = release
        .tag_name
        .trim()
        .strip_prefix('v')
        .unwrap_or(release.tag_name.trim())
        .to_owned();
    let update_available = is_newer_version(&current, &latest_clean);

    let asset_url = release
        .assets
        .iter()
        .find(|a| a.name == TARGET_ASSET_NAME)
        .map(|a| a.browser_download_url.clone());

    let sha256sums_url = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS.txt")
        .map(|a| a.browser_download_url.clone());

    // Keep release notes concise for the settings card.
    let notes_excerpt: String = release.body.chars().take(600).collect();

    Ok(UpdateCheckDto {
        current_version: current,
        latest_version: latest_clean,
        update_available,
        release_url: release.html_url,
        release_notes: notes_excerpt,
        published_at: release.published_at,
        asset_name: TARGET_ASSET_NAME.to_owned(),
        asset_url,
        sha256sums_url,
    })
}

fn stream_and_hash_to_file(
    agent: &ureq::Agent,
    asset_url: &str,
    target_path: &PathBuf,
) -> Result<[u8; 32], String> {
    let mut asset_resp = agent
        .get(asset_url)
        .call()
        .map_err(|e| format!("Installer-Download fehlgeschlagen: {e}"))?;
    let mut reader = asset_resp.body_mut().as_reader().take(MAX_INSTALLER_BYTES);

    let mut file = File::create(target_path)
        .map_err(|e| format!("Installer-Datei konnte nicht angelegt werden: {e}"))?;
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; 32 * 1024].into_boxed_slice();
    let mut total_bytes: u64 = 0;

    loop {
        let n = reader.read(&mut chunk).map_err(|e| {
            let _ = fs::remove_file(target_path);
            format!("Download abgebrochen: {e}")
        })?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes >= MAX_INSTALLER_BYTES {
            let _ = fs::remove_file(target_path);
            return Err("Update-Datei überschreitet das Sicherheitslimit (128 MiB).".to_owned());
        }
        hasher.update(&chunk[..n]);
        file.write_all(&chunk[..n]).map_err(|e| {
            let _ = fs::remove_file(target_path);
            format!("Schreibfehler beim Update-Download: {e}")
        })?;
    }
    file.sync_all()
        .map_err(|e| format!("Installer-Sync fehlgeschlagen: {e}"))?;
    drop(file);

    let actual_digest = hasher.finalize();
    let mut actual_hash = [0u8; 32];
    actual_hash.copy_from_slice(&actual_digest);
    Ok(actual_hash)
}

/// Downloads `SHA256SUMS.txt` and the official installer binary, verifies SHA-256
/// byte-for-byte in constant time, and launches the Windows NSIS setup installer.
pub fn download_and_verify_update(
    asset_url: &str,
    sha256sums_url: &str,
    portable_mode: bool,
) -> Result<UpdateInstallDto, String> {
    if portable_mode {
        return Err(
            "Im Portable-USB-Modus wird kein PC-Installer gestartet. Lade das neue Release direkt von GitHub auf deinen USB-Stick."
                .to_owned(),
        );
    }

    validate_release_url(asset_url)?;
    validate_release_url(sha256sums_url)?;

    let agent = build_tls_agent(120);

    // 1. Download SHA256SUMS.txt with strict size limit
    let mut sums_resp = agent
        .get(sha256sums_url)
        .call()
        .map_err(|e| format!("SHA256SUMS.txt konnte nicht geladen werden: {e}"))?;
    let mut sums_buf = Vec::new();
    sums_resp
        .body_mut()
        .as_reader()
        .take(MAX_SUMS_BYTES)
        .read_to_end(&mut sums_buf)
        .map_err(|e| format!("SHA256SUMS.txt Lesefehler: {e}"))?;
    let sums_text = String::from_utf8(sums_buf)
        .map_err(|_| "SHA256SUMS.txt enthält ungültiges UTF-8.".to_owned())?;
    let expected_hash = parse_sha256_for_asset(&sums_text, TARGET_ASSET_NAME)?;

    // 2. Prepare isolated temp directory & stream download while hashing
    let update_dir = std::env::temp_dir().join("aegis-vault-update");
    fs::create_dir_all(&update_dir)
        .map_err(|e| format!("Temporärer Update-Ordner fehlgeschlagen: {e}"))?;
    let target_path: PathBuf = update_dir.join(TARGET_ASSET_NAME);
    let _ = fs::remove_file(&target_path);

    let actual_hash = stream_and_hash_to_file(&agent, asset_url, &target_path)?;

    // 3. Constant-time SHA-256 verification
    if !bool::from(actual_hash.ct_eq(&expected_hash)) {
        let _ = fs::remove_file(&target_path);
        return Err(
            "SICHERHEITSWARNUNG: SHA-256-Prüfsumme stimmt nicht überein! Update-Datei wurde sofort gelöscht."
                .to_owned(),
        );
    }

    let verified_hex = HEXLOWER.encode(&actual_hash);
    let path_str = target_path.to_string_lossy().into_owned();

    // 4. Launch verified installer on Windows/macOS; on Linux mark executable and report path
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new(&target_path)
            .spawn()
            .map_err(|e| format!("Setup-Installer konnte nicht gestartet werden: {e}"))?;
        Ok(UpdateInstallDto {
            verified_sha256: verified_hex,
            installer_path: path_str,
            launched_installer: true,
            message:
                "SHA-256 verifiziert! Der Windows-Setup-Installer wurde gestartet — Aegis Vault wird nun sicher gesperrt und beendet."
                    .to_owned(),
        })
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&target_path)
            .spawn()
            .map_err(|e| format!("macOS DMG konnte nicht geöffnet werden: {e}"))?;
        Ok(UpdateInstallDto {
            verified_sha256: verified_hex,
            installer_path: path_str.clone(),
            launched_installer: false,
            message: format!(
                "SHA-256 verifiziert! Das macOS-Image (AegisVault-universal.dmg) wurde geöffnet: {path_str}"
            ),
        })
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target_path, fs::Permissions::from_mode(0o755));
        }
        Ok(UpdateInstallDto {
            verified_sha256: verified_hex,
            installer_path: path_str.clone(),
            launched_installer: false,
            message: format!(
                "SHA-256 verifiziert! Neue Linux-Binary liegt bereit unter: {path_str}"
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("1.0.0", "1.1.0"));
        assert!(is_newer_version("1.0.0", "v1.0.1"));
        assert!(is_newer_version("1.9.9", "2.0.0"));
        assert!(!is_newer_version("1.1.0", "1.1.0"));
        assert!(!is_newer_version("1.1.0", "1.0.9"));
        assert!(!is_newer_version("1.1.0", "invalid"));
    }

    #[test]
    fn sha256sums_parser_extracts_exact_asset() {
        let sample = "\
4aa95ef5cb1d06ae8dc02efbf44e360aec1f540ad285b73442cf7cc5627ffc5c  AegisVault-x64-setup.exe
0cb68cad020072a305c7494e17f14d5380c5aefb8eaae635dfd64e40b02bc27e  AegisVault-x64.msi
";
        let digest = parse_sha256_for_asset(sample, "AegisVault-x64-setup.exe");
        assert!(digest.is_ok());
        assert_eq!(
            HEXLOWER.encode(&digest.unwrap_or([0u8; 32])),
            "4aa95ef5cb1d06ae8dc02efbf44e360aec1f540ad285b73442cf7cc5627ffc5c"
        );
        assert!(parse_sha256_for_asset(sample, "missing.exe").is_err());
    }

    #[test]
    fn release_url_validation_rejects_untrusted_hosts() {
        assert!(validate_release_url(
            "https://github.com/JelacicBan/aegis-vault/releases/download/v1.1.0/AegisVault-x64-setup.exe"
        )
        .is_ok());
        assert!(validate_release_url("https://evil.example.com/setup.exe").is_err());
        assert!(validate_release_url("http://github.com/JelacicBan/aegis-vault/releases/download/v1.1.0/x.exe").is_err());
    }
}
