//! USB Hardware Key provisioning, auto-detection, Dead-Man's Switch verification,
//! and Zero-Footprint Portable USB ("Vault to Go") creation.
//!
//! Zero `unsafe` code. All secret key material is held in `Zeroizing` / `SecretKey`.

use std::io::Write;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use zeroize::Zeroizing;

use crate::crypto::ct_eq_bytes;
use crate::error::VaultError;
use crate::format::VaultFile;
use crate::model::current_unix_timestamp;
use crate::secrets::SecretKey;
use crate::storage::{save_secret_key_file, save_vault_atomic, write_atomic_with_backup};

/// Directory created on a USB drive when provisioned as an Aegis Hardware Key.
pub const USB_KEY_DIR_NAME: &str = "AEGIS-KEY";
/// Key file name inside `AEGIS-KEY/`.
pub const USB_KEY_FILE_NAME: &str = "aegis.key";
/// Local binding config stored next to `vault.aegis` when USB-Hardware-Key mode is active.
pub const USB_BINDING_FILE_NAME: &str = "usb-key.cfg";
/// Portable directory created on a USB drive when building a Portable Top-Secret USB.
pub const PORTABLE_DIR_NAME: &str = "AegisVault-Portable";
/// Marker file placed next to the portable executable (`AegisVault.exe` / `aegis-vault-gui`).
pub const PORTABLE_MARKER_NAME: &str = "aegis-portable.marker";

const MAX_KEY_FILE_BYTES: u64 = 4_096;
const USB_KEY_HEADER: &str = "AEGIS_USB_KEY_V1";
const USB_BINDING_HEADER: &str = "AEGIS_USB_BINDING_V1";

/// Role assigned to a provisioned USB Hardware Key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbKeyRole {
    Primary,
    Backup,
}

impl UsbKeyRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Backup => "backup",
        }
    }

    fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("backup") {
            Self::Backup
        } else {
            Self::Primary
        }
    }
}

/// Non-secret metadata for a detected Aegis USB Hardware Key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedUsbKey {
    pub drive_root: PathBuf,
    pub key_file_path: PathBuf,
    pub vault_id_hex: String,
    pub role: UsbKeyRole,
    pub label: String,
    pub created_at: i64,
}

/// Non-secret local USB binding configuration stored alongside `vault.aegis`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbBindingConfig {
    pub vault_id_hex: String,
    pub require_usb: bool,
    pub dead_mans_switch: bool,
    pub label: String,
}

/// Paths resolved when Aegis Vault is launched in Zero-Footprint Portable USB mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortablePaths {
    pub root_dir: PathBuf,
    pub marker_path: PathBuf,
    pub vault_path: PathBuf,
    pub key_path: PathBuf,
}

/// Encodes a 16-byte `vault_id` into lowercase hex.
#[must_use]
pub fn vault_id_to_hex(vault_id: &[u8; 16]) -> String {
    HEXLOWER.encode(vault_id)
}

/// Returns the local `usb-key.cfg` path associated with `vault_path`.
#[must_use]
pub fn usb_binding_path_for(vault_path: &Path) -> PathBuf {
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join(USB_BINDING_FILE_NAME)
}

/// Loads local USB binding configuration if present.
pub fn load_usb_binding(vault_path: &Path) -> Result<Option<UsbBindingConfig>, VaultError> {
    let path = usb_binding_path_for(vault_path);
    if !path.exists() {
        return Ok(None);
    }
    let meta = std::fs::metadata(&path)?;
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(VaultError::UsbKeyError(
            "usb-key.cfg exceeds maximum allowed size".to_owned(),
        ));
    }
    let text = std::fs::read_to_string(&path)?;
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some(USB_BINDING_HEADER) {
        return Err(VaultError::UsbKeyError(
            "invalid usb-key.cfg header".to_owned(),
        ));
    }
    let mut vault_id_hex = String::new();
    let mut require_usb = false;
    let mut dead_mans_switch = true;
    let mut label = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "vault_id" => vault_id_hex = v.trim().to_ascii_lowercase(),
                "require_usb" => require_usb = v.trim().eq_ignore_ascii_case("true"),
                "dead_mans_switch" => dead_mans_switch = v.trim().eq_ignore_ascii_case("true"),
                "label" => label = sanitize_label(v),
                _ => {}
            }
        }
    }
    if vault_id_hex.len() != 32 {
        return Err(VaultError::UsbKeyError(
            "invalid vault_id in usb-key.cfg".to_owned(),
        ));
    }
    Ok(Some(UsbBindingConfig {
        vault_id_hex,
        require_usb,
        dead_mans_switch,
        label,
    }))
}

/// Atomically writes local USB binding configuration next to `vault_path`.
pub fn save_usb_binding(vault_path: &Path, cfg: &UsbBindingConfig) -> Result<(), VaultError> {
    let path = usb_binding_path_for(vault_path);
    let label = sanitize_label(&cfg.label);
    let content = format!(
        "{USB_BINDING_HEADER}\nvault_id={}\nrequire_usb={}\ndead_mans_switch={}\nlabel={label}\n",
        cfg.vault_id_hex.to_ascii_lowercase(),
        cfg.require_usb,
        cfg.dead_mans_switch
    );
    write_atomic_with_backup(&path, content.as_bytes(), false)
}

/// Removes local USB binding configuration (returns vault to Standard mode).
pub fn remove_usb_binding(vault_path: &Path) -> Result<(), VaultError> {
    let path = usb_binding_path_for(vault_path);
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    Ok(())
}

/// Provisions a USB drive (or target directory) as an Aegis Hardware Unlock Key and
/// immediately reads back & constant-time-verifies the written key before returning.
pub fn write_usb_key(
    drive_root: &Path,
    vault_id: &[u8; 16],
    secret_key: &SecretKey,
    role: UsbKeyRole,
    label: &str,
) -> Result<PathBuf, VaultError> {
    if !drive_root.is_dir() {
        return Err(VaultError::UsbKeyError(
            "Ziel-Laufwerk wurde nicht gefunden oder ist nicht bereit.".to_owned(),
        ));
    }

    let key_dir = drive_root.join(USB_KEY_DIR_NAME);
    std::fs::create_dir_all(&key_dir)?;
    let key_path = key_dir.join(USB_KEY_FILE_NAME);

    let vault_id_hex = vault_id_to_hex(vault_id);
    let clean_label = sanitize_label(label);
    let created_at = current_unix_timestamp();
    let formatted_sk = secret_key.to_formatted();

    let payload = Zeroizing::new(format!(
        "{USB_KEY_HEADER}\nvault_id={vault_id_hex}\nrole={}\nlabel={clean_label}\ncreated_at={created_at}\nsecret_key={}\n",
        role.as_str(),
        formatted_sk.as_str()
    ));

    write_atomic_with_backup(&key_path, payload.as_bytes(), false)?;

    // Write a short human-readable README so the drive is recognizable and not formatted by accident.
    let readme_path = key_dir.join("README.txt");
    let readme = format!(
        "AEGIS VAULT — HARDWARE USB KEY ({})\r\n\
         ==================================================\r\n\
         Dieser Ordner enthaelt den 128-Bit Hardware-Schluessel fuer deinen Aegis Vault.\r\n\
         Vault-ID: {vault_id_hex}\r\n\
         Label:    {clean_label}\r\n\r\n\
         NICHT LOESCHEN! Ohne diesen Stick (oder einen Backup-USB-Key / gedruckten Secret Key)\r\n\
         kann der verschluesselte Vault auf dem PC nicht entsperrt werden.\r\n",
        role.as_str().to_uppercase()
    );
    let _ = write_atomic_with_backup(&readme_path, readme.as_bytes(), false);

    // Mandatory read-back verification before caller may delete local vault.key!
    let (verified_meta, verified_sk) = read_usb_key_file(&key_path, drive_root)?;
    if verified_meta.vault_id_hex != vault_id_hex
        || !ct_eq_bytes(verified_sk.as_bytes(), secret_key.as_bytes())
    {
        return Err(VaultError::UsbKeyError(
            "USB-Key-Verifikation fehlgeschlagen (Rücklesetest stimmt nicht überein).".to_owned(),
        ));
    }

    Ok(key_path)
}

/// Reads and parses an Aegis USB Key file (`AEGIS-KEY/aegis.key`).
pub fn read_usb_key_file(
    key_path: &Path,
    drive_root: &Path,
) -> Result<(DetectedUsbKey, SecretKey), VaultError> {
    let meta = std::fs::metadata(key_path)?;
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(VaultError::UsbKeyError(
            "USB-Key-Datei überschreitet das 4-KiB-Limit.".to_owned(),
        ));
    }
    let content = Zeroizing::new(std::fs::read_to_string(key_path)?);
    let mut lines = content.lines();
    if lines.next().map(str::trim) != Some(USB_KEY_HEADER) {
        return Err(VaultError::UsbKeyError(
            "Ungültiges Aegis-USB-Key-Format.".to_owned(),
        ));
    }

    let mut vault_id_hex = String::new();
    let mut role = UsbKeyRole::Primary;
    let mut label = String::new();
    let mut created_at = 0i64;
    let mut secret_key: Option<SecretKey> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "vault_id" => vault_id_hex = v.trim().to_ascii_lowercase(),
                "role" => role = UsbKeyRole::parse(v.trim()),
                "label" => label = sanitize_label(v),
                "created_at" => created_at = v.trim().parse::<i64>().unwrap_or(0),
                "secret_key" => secret_key = Some(SecretKey::parse_formatted(v.trim())?),
                _ => {}
            }
        }
    }

    let Some(sk) = secret_key else {
        return Err(VaultError::InvalidSecretKey);
    };
    if vault_id_hex.len() != 32 {
        return Err(VaultError::UsbKeyError(
            "Ungültige Vault-ID im USB-Key.".to_owned(),
        ));
    }

    let detected = DetectedUsbKey {
        drive_root: drive_root.to_path_buf(),
        key_file_path: key_path.to_path_buf(),
        vault_id_hex,
        role,
        label: if label.is_empty() {
            "Aegis USB Key".to_owned()
        } else {
            label
        },
        created_at,
    };

    Ok((detected, sk))
}

/// Scans all candidate removable/external drives for an Aegis USB Key matching `vault_id`.
#[must_use]
pub fn scan_for_matching_usb_key(vault_id: &[u8; 16]) -> Option<(DetectedUsbKey, SecretKey)> {
    let expected_hex = vault_id_to_hex(vault_id);
    for drive in vault_os::list_candidate_key_roots() {
        let candidate = drive.root_path.join(USB_KEY_DIR_NAME).join(USB_KEY_FILE_NAME);
        if candidate.is_file() {
            if let Ok((meta, sk)) = read_usb_key_file(&candidate, &drive.root_path) {
                if meta.vault_id_hex == expected_hex {
                    return Some((meta, sk));
                }
            }
        }
    }
    None
}

/// Checks whether a specific previously-detected USB key file is still mounted and valid
/// (used by the 500 ms Dead-Man's Switch watchdog).
#[must_use]
pub fn is_usb_key_still_present(key_path: &Path, expected_vault_id_hex: &str) -> bool {
    let Some(parent) = key_path.parent().and_then(Path::parent) else {
        return false;
    };
    let Ok((meta, _sk)) = read_usb_key_file(key_path, parent) else {
        return false;
    };
    meta.vault_id_hex == expected_vault_id_hex
}

/// Detects whether Aegis Vault was launched from a Zero-Footprint Portable USB folder
/// (`aegis-portable.marker` present alongside the running executable).
#[must_use]
pub fn detect_portable_mode(exe_path: &Path) -> Option<PortablePaths> {
    let dir = exe_path.parent()?;
    let marker_path = dir.join(PORTABLE_MARKER_NAME);
    if !marker_path.is_file() {
        return None;
    }
    Some(PortablePaths {
        root_dir: dir.to_path_buf(),
        marker_path,
        vault_path: dir.join("vault.aegis"),
        key_path: dir.join("vault.key"),
    })
}

/// Creates a self-contained, Zero-Footprint Portable Top-Secret USB folder on `drive_root`:
/// `<drive_root>/AegisVault-Portable/` containing the app executable, `vault.aegis`,
/// `vault.key`, and `aegis-portable.marker`.
pub fn create_portable_usb(
    drive_root: &Path,
    current_exe: &Path,
    vault_file: &VaultFile,
    secret_key: &SecretKey,
) -> Result<PathBuf, VaultError> {
    if !drive_root.is_dir() {
        return Err(VaultError::UsbKeyError(
            "Ziel-Laufwerk wurde nicht gefunden oder ist nicht bereit.".to_owned(),
        ));
    }

    let portable_dir = drive_root.join(PORTABLE_DIR_NAME);
    std::fs::create_dir_all(&portable_dir)?;

    let exe_target_name = if cfg!(windows) {
        "AegisVault.exe"
    } else {
        "aegis-vault-gui"
    };
    let exe_target = portable_dir.join(exe_target_name);
    if current_exe.is_file() {
        std::fs::copy(current_exe, &exe_target)?;
    }

    let vault_target = portable_dir.join("vault.aegis");
    save_vault_atomic(&vault_target, vault_file)?;

    let key_target = portable_dir.join("vault.key");
    save_secret_key_file(&key_target, secret_key)?;

    let marker_target = portable_dir.join(PORTABLE_MARKER_NAME);
    let marker_body = format!(
        "AEGIS_PORTABLE_V1\nvault_id={}\ncreated_at={}\n",
        vault_id_to_hex(&vault_file.header.vault_id),
        current_unix_timestamp()
    );
    write_atomic_with_backup(&marker_target, marker_body.as_bytes(), false)?;

    // Also add a concise usage guide on the portable drive.
    let readme_path = portable_dir.join("README-PORTABLE.txt");
    let readme = "AEGIS VAULT — PORTABLE TOP-SECRET USB\r\n\
                  ==================================================\r\n\
                  Starte AegisVault.exe direkt von diesem USB-Stick.\r\n\
                  - Zero-Footprint: Speichert nichts in %APPDATA% auf dem Gast-PC.\r\n\
                  - Dead-Man's Switch: Stick abziehen = sofortige Sperre & RAM-Loeschung.\r\n\
                  - Privacy Shield: Blockiert Screenshots & Screen-Recording unter Windows 11.\r\n";
    let mut f = std::fs::File::create(&readme_path)?;
    f.write_all(readme.as_bytes())?;
    let _ = f.sync_all();

    // Verify marker + vault file parse cleanly back from the USB stick.
    let _ = crate::storage::load_vault_file(&vault_target)?;
    let verified_sk = crate::storage::load_secret_key_file(&key_target)?;
    if !ct_eq_bytes(verified_sk.as_bytes(), secret_key.as_bytes()) {
        return Err(VaultError::UsbKeyError(
            "Portable-USB-Verifikation fehlgeschlagen.".to_owned(),
        ));
    }

    Ok(portable_dir)
}

fn sanitize_label(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && *c != '\n' && *c != '\r')
        .take(48)
        .collect::<String>()
        .trim()
        .to_owned()
}
