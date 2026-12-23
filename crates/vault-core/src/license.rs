//! 100% offline Ed25519 cryptographic license key verification for Aegis Vault Open-Core.
//!
//! No license servers, no internet access, no hardware fingerprinting, and no telemetry.
//! Production builds embed the seller's Ed25519 public key via the compile-time environment
//! variable `AEGIS_LICENSE_PUBKEY_HEX` (64 hex chars = 32 bytes). The matching private signing
//! key lives strictly offline with `aegis-keygen`.

use std::path::{Path, PathBuf};

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::error::VaultError;
use crate::model::current_unix_timestamp;
use crate::storage::write_atomic_with_backup;

/// File name for persisted local Pro license key next to `vault.aegis`.
pub const LICENSE_FILE_NAME: &str = "license.key";

const LICENSE_DOMAIN: &[u8] = b"AEGIS-LICENSE-V1";
const LICENSE_VERSION: u8 = 1;
const PAYLOAD_LEN: usize = 14;
const SIGNATURE_LEN: usize = 64;
const TOTAL_RAW_LEN: usize = PAYLOAD_LEN + SIGNATURE_LEN;
const MAX_LICENSE_INPUT_BYTES: usize = 512;

/// Epoch offset for `issued_day`: 2026-01-01 00:00:00 UTC.
const EPOCH_2026_UNIX: i64 = 1_767_225_600;

/// Built-in default Ed25519 public key used ONLY when `AEGIS_LICENSE_PUBKEY_HEX` is not set
/// at compile time (development & automated tests).
///
/// Production release builds MUST set `AEGIS_LICENSE_PUBKEY_HEX` via GitHub Actions variables
/// to your own key generated with `aegis-keygen init-keypair`.
const DEV_FALLBACK_PUBKEY_HEX: &str =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

/// Licensed product tier encoded in a signed offline key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseTier {
    ProLifetime,
    Team,
    Family,
}

impl LicenseTier {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::ProLifetime => 1,
            Self::Team => 2,
            Self::Family => 3,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProLifetime => "Pro Lifetime",
            Self::Team => "Team",
            Self::Family => "Family & Estate",
        }
    }

    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::ProLifetime => "AEGIS-PRO-",
            Self::Team => "AEGIS-TEAM-",
            Self::Family => "AEGIS-FAM-",
        }
    }

    fn from_code(code: u8) -> Result<Self, VaultError> {
        match code {
            1 => Ok(Self::ProLifetime),
            2 => Ok(Self::Team),
            3 => Ok(Self::Family),
            _ => Err(VaultError::InvalidLicense(format!(
                "unsupported license tier {code}"
            ))),
        }
    }
}

/// Verified, non-secret metadata extracted from a cryptographically valid offline license key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseInfo {
    pub version: u8,
    pub tier: LicenseTier,
    pub issued_day: u16,
    pub key_id_hex: String,
    pub flags: u16,
}

/// Returns the active 32-byte Ed25519 verifying key embedded in this build.
///
/// Reads `AEGIS_LICENSE_PUBKEY_HEX` at compile time if present; otherwise falls back to the
/// development test key.
#[must_use]
pub fn active_license_pubkey() -> [u8; 32] {
    let hex_str = option_env!("AEGIS_LICENSE_PUBKEY_HEX")
        .filter(|s| s.trim().len() == 64)
        .unwrap_or(DEV_FALLBACK_PUBKEY_HEX);
    parse_pubkey_hex(hex_str).unwrap_or([0u8; 32])
}

/// Parses a 64-character hex string into a 32-byte Ed25519 public key.
pub fn parse_pubkey_hex(hex_str: &str) -> Result<[u8; 32], VaultError> {
    let clean = hex_str.trim().to_ascii_lowercase();
    let bytes = HEXLOWER
        .decode(clean.as_bytes())
        .map_err(|_| VaultError::InvalidLicense("invalid hex public key".to_owned()))?;
    if bytes.len() != 32 {
        return Err(VaultError::InvalidLicense(
            "public key must be exactly 32 bytes (64 hex chars)".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    // Validate point decompression immediately.
    let _ = VerifyingKey::from_bytes(&out)
        .map_err(|_| VaultError::InvalidLicense("invalid Ed25519 public key point".to_owned()))?;
    Ok(out)
}

/// Returns today's day index since 2026-01-01 UTC (clamped to `u16::MAX`).
#[must_use]
pub fn current_license_day() -> u16 {
    let now = current_unix_timestamp();
    let delta = now.saturating_sub(EPOCH_2026_UNIX).max(0) / 86_400;
    u16::try_from(delta).unwrap_or(u16::MAX)
}

/// Signs a new offline license key using a 32-byte Ed25519 private seed.
///
/// Used exclusively by `aegis-keygen` (private seller tool) and automated unit tests.
pub fn sign_license_key(
    signing_seed: &[u8; 32],
    tier: LicenseTier,
    issued_day: u16,
    key_id: [u8; 8],
) -> Result<String, VaultError> {
    let signing_key = SigningKey::from_bytes(signing_seed);

    let mut payload = [0u8; PAYLOAD_LEN];
    payload[0] = LICENSE_VERSION;
    payload[1] = tier.code();
    payload[2..4].copy_from_slice(&issued_day.to_le_bytes());
    payload[4..12].copy_from_slice(&key_id);
    payload[12..14].copy_from_slice(&0u16.to_le_bytes());

    let msg = build_signed_message(&payload);
    let sig = signing_key.sign(&msg);

    let mut raw = [0u8; TOTAL_RAW_LEN];
    raw[..PAYLOAD_LEN].copy_from_slice(&payload);
    raw[PAYLOAD_LEN..].copy_from_slice(&sig.to_bytes());

    let encoded = BASE64URL_NOPAD.encode(&raw);
    Ok(format!("{}{encoded}", tier.prefix()))
}

/// Cryptographically verifies an offline `AEGIS-PRO-...` or `AEGIS-TEAM-...` license key
/// against `pubkey_bytes` using Ed25519.
pub fn verify_license_key(raw_input: &str, pubkey_bytes: &[u8; 32]) -> Result<LicenseInfo, VaultError> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_LICENSE_INPUT_BYTES {
        return Err(VaultError::InvalidLicense(
            "license key length out of bounds".to_owned(),
        ));
    }

    let (expected_tier, body) = if let Some(rest) = trimmed.strip_prefix("AEGIS-PRO-") {
        (LicenseTier::ProLifetime, rest)
    } else if let Some(rest) = trimmed.strip_prefix("AEGIS-FAM-") {
        (LicenseTier::Family, rest)
    } else if let Some(rest) = trimmed.strip_prefix("AEGIS-TEAM-") {
        (LicenseTier::Team, rest)
    } else {
        return Err(VaultError::InvalidLicense(
            "license key must start with AEGIS-PRO-, AEGIS-FAM-, or AEGIS-TEAM-".to_owned(),
        ));
    };

    // Strip optional whitespace (e.g. copy-paste line wraps from emails).
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = BASE64URL_NOPAD
        .decode(compact.as_bytes())
        .map_err(|_| VaultError::InvalidLicense("malformed base64url encoding".to_owned()))?;
    if decoded.len() != TOTAL_RAW_LEN {
        return Err(VaultError::InvalidLicense(
            "unexpected license key byte length".to_owned(),
        ));
    }

    let payload = &decoded[..PAYLOAD_LEN];
    let sig_slice = &decoded[PAYLOAD_LEN..];

    let version = payload[0];
    if version != LICENSE_VERSION {
        return Err(VaultError::InvalidLicense(format!(
            "unsupported license version {version}"
        )));
    }
    let tier = LicenseTier::from_code(payload[1])?;
    if tier != expected_tier {
        return Err(VaultError::InvalidLicense(
            "license prefix does not match signed tier".to_owned(),
        ));
    }

    let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|_| VaultError::InvalidLicense("invalid verifier public key".to_owned()))?;
    let mut sig_arr = [0u8; SIGNATURE_LEN];
    sig_arr.copy_from_slice(sig_slice);
    let signature = Signature::from_bytes(&sig_arr);

    let msg = build_signed_message(payload);
    verifying_key
        .verify(&msg, &signature)
        .map_err(|_| VaultError::InvalidLicense("Ed25519 signature verification failed".to_owned()))?;

    let issued_day = u16::from_le_bytes([payload[2], payload[3]]);
    let key_id_hex = HEXLOWER.encode(&payload[4..12]);
    let flags = u16::from_le_bytes([payload[12], payload[13]]);

    Ok(LicenseInfo {
        version,
        tier,
        issued_day,
        key_id_hex,
        flags,
    })
}

/// Returns the local `license.key` path associated with `vault_path`.
#[must_use]
pub fn license_path_for(vault_path: &Path) -> PathBuf {
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(LICENSE_FILE_NAME)
}

/// Loads and cryptographically verifies `license.key` next to `vault_path` if present.
pub fn load_license_file(
    vault_path: &Path,
    pubkey_bytes: &[u8; 32],
) -> Result<Option<LicenseInfo>, VaultError> {
    let path = license_path_for(vault_path);
    if !path.is_file() {
        return Ok(None);
    }
    let meta = std::fs::metadata(&path)?;
    if meta.len() > MAX_LICENSE_INPUT_BYTES as u64 {
        return Err(VaultError::InvalidLicense(
            "license file exceeds maximum size".to_owned(),
        ));
    }
    let raw = std::fs::read_to_string(&path)?;
    let info = verify_license_key(&raw, pubkey_bytes)?;
    Ok(Some(info))
}

/// Verifies `raw_key` and atomically persists it to `license.key` next to `vault_path`.
pub fn save_license_file(
    vault_path: &Path,
    raw_key: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<LicenseInfo, VaultError> {
    let info = verify_license_key(raw_key, pubkey_bytes)?;
    let path = license_path_for(vault_path);
    let normalized = format!("{}\n", raw_key.trim());
    write_atomic_with_backup(&path, normalized.as_bytes(), false)?;
    Ok(info)
}

/// Removes any saved `license.key` next to `vault_path`.
pub fn remove_license_file(vault_path: &Path) -> Result<(), VaultError> {
    let path = license_path_for(vault_path);
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    Ok(())
}

fn build_signed_message(payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(LICENSE_DOMAIN.len() + payload.len());
    msg.extend_from_slice(LICENSE_DOMAIN);
    msg.extend_from_slice(payload);
    msg
}
