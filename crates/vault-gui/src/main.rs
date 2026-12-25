//! Aegis Vault Desktop — Hardened Tauri v2 Rust backend.
//!
//! All cryptography, OS memory locking, owner-only file persistence, brute-force throttling,
//! and Windows 11 private clipboard handling execute strictly in Rust (`vault-core` + `vault-os`).
//! `unsafe` code is strictly forbidden in this crate.

#![forbid(unsafe_code)]
#![deny(warnings)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod hibp;
mod updater;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, State, WebviewWindowBuilder};
use vault_core::audit::DEFAULT_MAX_PASSWORD_AGE_DAYS;
use vault_core::model::current_unix_timestamp;
use vault_core::{
    active_license_pubkey, audit_vault, combine_secret_key_shares, copy_matching_attachments,
    create_portable_usb as core_create_portable_usb, decode_totp_qr_png,
    delete_encrypted_attachment, detect_portable_mode, fill_random, generate_diceware_passphrase,
    generate_password, generate_totp_code, import_csv, is_usb_key_still_present,
    list_all_attachments, list_attachments_for_entry, load_license_file, load_panic_wipe_attempts,
    load_secret_key_file, load_usb_binding, load_vault_file, merge_vault_payloads,
    parse_otpauth_uri, read_encrypted_attachment, reencrypt_all_attachments, remove_license_file,
    remove_usb_binding, save_encrypted_attachment, save_license_file, save_panic_wipe_attempts,
    save_secret_key_file, save_usb_binding, save_vault_atomic, scan_for_matching_usb_key,
    split_secret_key, validate_master_password, validate_totp_secret, vault_id_to_hex,
    write_usb_key, AttachmentMeta, BruteForceGuard, CsvImportFormat, DetectedUsbKey,
    GeneratorOptions, KdfParams, LicenseInfo, MasterPassword, MergeSummary, RecoveryCode,
    SecretKey, UnlockedVault, UsbBindingConfig, UsbKeyRole, VaultEntry, VaultError, VaultKey,
    DEFAULT_AUTO_LOCK_SECS, MAX_ATTACHMENT_BYTES, MIN_PASSWORD_LENGTH, PORTABLE_DIR_NAME,
    USB_KEY_DIR_NAME, USB_KEY_FILE_NAME,
};
use vault_os::{
    auto_type_credentials, disable_core_dumps, install_secure_panic_hook, list_removable_drives,
    secure_delete_file, ClipboardGuard, DEFAULT_CLIPBOARD_CLEAR_SECS,
};
use zeroize::Zeroizing;

use crate::hibp::{check_vault_breaches_gui, GuiBreachFinding};
use crate::updater::{
    check_latest_release, download_and_verify_update, UpdateCheckDto, UpdateInstallDto,
};

#[allow(clippy::struct_excessive_bools)]
struct SharedState {
    vault_path: PathBuf,
    key_path: PathBuf,
    portable_marker: Option<PathBuf>,
    ephemeral_webview_dir: Option<PathBuf>,
    vault: Option<UnlockedVault>,
    /// Secret key kept in OS-locked memory (`VirtualLock`/`mlock`) ONLY while unlocked so
    /// USB-only sessions can clone backup sticks, export portable USBs, or rotate keys.
    /// Zeroized immediately on Lock / Auto-Lock / Dead-Man's Switch / Exit.
    active_secret_key: Option<SecretKey>,
    /// USB key used to unlock the current session (monitored every 500 ms by Dead-Man's Switch).
    active_usb_key: Option<DetectedUsbKey>,
    /// Latest matching USB key detected while locked (pushed to Lockscreen UI).
    detected_usb_on_lock: Option<DetectedUsbKey>,
    /// Cached `vault_id` from header on disk for lightweight 500 ms USB scanning while locked.
    cached_vault_id: Option<[u8; 16]>,
    usb_binding: Option<UsbBindingConfig>,
    /// Verified offline Ed25519 Pro license (`None` = Free Standard Edition).
    license: Option<LicenseInfo>,
    /// Ephemeral in-memory attachment metadata index (`entry_id_hex -> Vec<AttachmentMeta>`),
    /// cleared immediately on lock/add/delete/rotate so entry switching is O(1) without
    /// re-decrypting all `.aegisdoc` files on every click.
    attachments_cache: Option<HashMap<String, Vec<AttachmentMeta>>>,
    clipboard_guard: Option<ClipboardGuard>,
    last_activity: Instant,
    auto_lock_secs: u64,
    privacy_shield: bool,
    dead_mans_switch: bool,
    warnings: Vec<String>,
}

impl SharedState {
    fn new(
        vault_path: PathBuf,
        key_path: PathBuf,
        portable_marker: Option<PathBuf>,
        ephemeral_webview_dir: Option<PathBuf>,
        startup_warning: Option<String>,
    ) -> Self {
        let mut warnings = Vec::new();
        if let Some(w) = startup_warning {
            warnings.push(w);
        }
        let pubkey = active_license_pubkey();
        let license = load_license_file(&vault_path, &pubkey).ok().flatten();
        let pro_active = license.is_some();
        let usb_binding = load_usb_binding(&vault_path).ok().flatten();
        let dead_mans_switch = usb_binding.as_ref().is_none_or(|b| b.dead_mans_switch);
        let cached_vault_id = read_cached_vault_id(&vault_path);
        let detected_usb_on_lock = cached_vault_id
            .as_ref()
            .and_then(scan_for_matching_usb_key)
            .map(|(meta, _sk)| meta);
        Self {
            vault_path,
            key_path,
            portable_marker,
            ephemeral_webview_dir,
            vault: None,
            active_secret_key: None,
            active_usb_key: None,
            detected_usb_on_lock,
            cached_vault_id,
            usb_binding,
            license,
            attachments_cache: None,
            clipboard_guard: None,
            last_activity: Instant::now(),
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
            privacy_shield: pro_active,
            dead_mans_switch,
            warnings,
        }
    }

    fn is_pro(&self) -> bool {
        self.license.is_some()
    }

    fn require_pro(&self, feature: &str) -> Result<(), String> {
        if self.is_pro() {
            Ok(())
        } else {
            Err(format!(
                "PRO_REQUIRED:{feature} erfordert Aegis Vault Pro (einmaliger Offline-Lizenzschlüssel)."
            ))
        }
    }

    fn lock_and_zeroize(&mut self) {
        self.vault = None; // Immediately drops & zeroizes VaultKey and VaultPayload.
        self.active_secret_key = None; // Drops & zeroizes SecretKey in OS-locked RAM.
        self.active_usb_key = None;
        self.attachments_cache = None; // Drop all cached attachment filenames on lock.
        if let Some(guard) = self.clipboard_guard.take() {
            let _ = guard.clear_now();
        }
        self.cached_vault_id = read_cached_vault_id(&self.vault_path);
        self.usb_binding = load_usb_binding(&self.vault_path).ok().flatten();
        self.detected_usb_on_lock = self
            .cached_vault_id
            .as_ref()
            .and_then(scan_for_matching_usb_key)
            .map(|(meta, _sk)| meta);
    }

    fn persist(&mut self) -> Result<(), String> {
        let Some(ref mut v) = self.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        let sealed = v.seal().map_err(|e| e.to_string())?;
        save_vault_atomic(&self.vault_path, &sealed).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn clone_secret_key_for_op(&self) -> Result<SecretKey, String> {
        if let Some(ref sk) = self.active_secret_key {
            let formatted = sk.to_formatted();
            return SecretKey::parse_formatted(formatted.as_str()).map_err(|e| e.to_string());
        }
        if self.key_path.exists() {
            return load_secret_key_file(&self.key_path).map_err(|e| e.to_string());
        }
        if let Some(ref vid) = self.cached_vault_id {
            if let Some((_meta, sk)) = scan_for_matching_usb_key(vid) {
                return Ok(sk);
            }
        }
        Err("128-Bit Secret Key nicht verfügbar (weder lokal noch per USB-Key).".to_owned())
    }
}

fn read_cached_vault_id(vault_path: &Path) -> Option<[u8; 16]> {
    if !vault_path.is_file() {
        return None;
    }
    load_vault_file(vault_path)
        .ok()
        .map(|vf| vf.header.vault_id)
}

type AppHandleState = Arc<Mutex<SharedState>>;

#[derive(Serialize, Clone)]
struct UsbKeyBadgeDto {
    drive_root: String,
    label: String,
    role: String,
}

#[derive(Serialize)]
struct UsbDriveDto {
    root_path: String,
    label: String,
    filesystem: String,
    total_gb: String,
    free_gb: String,
    is_removable: bool,
    has_aegis_key: bool,
    has_portable_vault: bool,
}

#[derive(Serialize)]
struct UsbProvisionResultDto {
    key_file_path: String,
    local_key_removed: bool,
    status: StatusDto,
}

#[derive(Serialize)]
struct EmergencyKitDto {
    vault_id_hex: String,
    key_generation: u64,
    secret_key: String,
    vault_path: String,
    kdf_summary: String,
}

#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools)]
struct StatusDto {
    vault_exists: bool,
    key_exists: bool,
    unlocked: bool,
    vault_path: String,
    key_path: String,
    auto_lock_secs: u64,
    remaining_lock_secs: u64,
    entry_count: usize,
    favorites_count: usize,
    totp_count: usize,
    key_generation: u64,
    tags: Vec<TagCountDto>,
    warnings: Vec<String>,
    // Top-Secret USB & Privacy Suite status fields
    portable_mode: bool,
    privacy_shield: bool,
    dead_mans_switch: bool,
    usb_required: bool,
    usb_active: Option<UsbKeyBadgeDto>,
    usb_detected: Option<UsbKeyBadgeDto>,
    /// Stealth invariant: always `false` inside Duress mode; only reflects truth in Primary mode.
    duress_configured: bool,
    // Open-Core Offline Pro License status
    pro_active: bool,
    license_id: Option<String>,
    license_tier: Option<String>,
    panic_wipe_attempts: u32,
    app_version: String,
}

#[derive(Serialize)]
struct ShamirShareDto {
    index: u8,
    threshold: u8,
    total: u8,
    formatted: String,
}

#[derive(Serialize)]
struct ParsedTotpDto {
    issuer: Option<String>,
    account: Option<String>,
    secret: String,
}

#[derive(Serialize)]
struct TagCountDto {
    name: String,
    count: usize,
}

#[derive(Serialize)]
struct PasswordEvalDto {
    score: u8,
    length: usize,
    meets_policy: bool,
    hint: String,
}

#[derive(Serialize)]
struct CreatedVaultDto {
    secret_key: String,
    recovery_code: Option<String>,
    kdf_summary: String,
    vault_path: String,
    key_path: String,
}

#[derive(Serialize)]
struct EntrySummaryDto {
    id: String,
    title: String,
    username: String,
    url: Option<String>,
    tags: Vec<String>,
    favorite: bool,
    has_totp: bool,
    updated_at: i64,
}

#[derive(Serialize)]
struct HistoryItemDto {
    password: String,
    changed_at: i64,
}

#[derive(Serialize)]
struct TotpDto {
    code: String,
    remaining_secs: u64,
}

#[derive(Serialize)]
struct EntryDetailDto {
    id: String,
    title: String,
    username: String,
    password: String,
    password_score: u8,
    url: Option<String>,
    notes: Option<String>,
    tags: Vec<String>,
    has_totp: bool,
    totp_secret: Option<String>,
    totp: Option<TotpDto>,
    favorite: bool,
    created_at: i64,
    updated_at: i64,
    history: Vec<HistoryItemDto>,
}

#[derive(Deserialize)]
struct SaveEntryInput {
    id: Option<String>,
    title: String,
    username: String,
    password: String,
    url: Option<String>,
    notes: Option<String>,
    tags: Vec<String>,
    totp_secret: Option<String>,
    favorite: bool,
}

#[derive(Serialize)]
struct GeneratedSecretDto {
    value: String,
    entropy_bits: u32,
}

#[derive(Serialize)]
struct AuditWeakDto {
    id: String,
    title: String,
    score: u8,
    length: usize,
}

#[derive(Serialize)]
struct AuditOldDto {
    id: String,
    title: String,
    age_days: u64,
}

#[derive(Serialize)]
struct AuditReportDto {
    total_entries: usize,
    security_score: u8,
    weak_entries: Vec<AuditWeakDto>,
    duplicate_groups: Vec<Vec<String>>,
    old_entries: Vec<AuditOldDto>,
}

#[derive(Serialize)]
struct RotateKeyDto {
    key_generation: u64,
    recovery_code: Option<String>,
}

fn default_vault_path() -> PathBuf {
    if let Ok(path) = std::env::var("AEGIS_VAULT_PATH") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata)
            .join("aegis-vault")
            .join("vault.aegis");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".aegis-vault")
            .join("vault.aegis");
    }
    PathBuf::from("vault.aegis")
}

fn default_key_path(vault_path: &Path) -> PathBuf {
    if let Ok(path) = std::env::var("AEGIS_SECRET_KEY_PATH") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join("vault.key")
}

fn detected_to_badge(d: &DetectedUsbKey) -> UsbKeyBadgeDto {
    UsbKeyBadgeDto {
        drive_root: d.drive_root.display().to_string(),
        label: d.label.clone(),
        role: d.role.as_str().to_owned(),
    }
}

fn build_status(st: &SharedState) -> StatusDto {
    let remaining_lock_secs = if st.vault.is_some() && st.auto_lock_secs > 0 {
        st.auto_lock_secs
            .saturating_sub(st.last_activity.elapsed().as_secs())
    } else {
        0
    };

    let (entry_count, favorites_count, totp_count, key_generation, tags, duress_configured) =
        if let Some(ref v) = st.vault {
            let entries = &v.payload().entries;
            let favs = entries.iter().filter(|e| e.favorite).count();
            let totps = entries.iter().filter(|e| e.totp_secret.is_some()).count();
            let mut tag_map: BTreeMap<String, usize> = BTreeMap::new();
            for e in entries {
                for t in &e.tags {
                    *tag_map.entry(t.clone()).or_insert(0) += 1;
                }
            }
            let tag_list = tag_map
                .into_iter()
                .map(|(name, count)| TagCountDto { name, count })
                .collect();
            (
                entries.len(),
                favs,
                totps,
                v.header().key_generation,
                tag_list,
                // Stealth invariant: VaultPayload enforces false in Duress mode.
                v.payload().metadata.duress_configured && !v.is_duress_mode(),
            )
        } else {
            (0, 0, 0, 0, Vec::new(), false)
        };

    let usb_required = st.usb_binding.as_ref().is_some_and(|b| b.require_usb) && !st.key_path.exists();

    StatusDto {
        vault_exists: st.vault_path.exists(),
        key_exists: st.key_path.exists(),
        unlocked: st.vault.is_some(),
        vault_path: st.vault_path.display().to_string(),
        key_path: st.key_path.display().to_string(),
        auto_lock_secs: st.auto_lock_secs,
        remaining_lock_secs,
        entry_count,
        favorites_count,
        totp_count,
        key_generation,
        tags,
        warnings: st.warnings.clone(),
        portable_mode: st.portable_marker.is_some(),
        privacy_shield: st.privacy_shield && st.is_pro(),
        dead_mans_switch: st.dead_mans_switch,
        usb_required,
        usb_active: st.active_usb_key.as_ref().map(detected_to_badge),
        usb_detected: st.detected_usb_on_lock.as_ref().map(detected_to_badge),
        duress_configured,
        pro_active: st.is_pro(),
        license_id: st.license.as_ref().map(|l| l.key_id_hex.clone()),
        license_tier: st.license.as_ref().map(|l| l.tier.as_str().to_owned()),
        panic_wipe_attempts: load_panic_wipe_attempts(&st.vault_path),
        app_version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn get_status(state: State<'_, AppHandleState>) -> Result<StatusDto, String> {
    let st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    Ok(build_status(&st))
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn touch_activity(state: State<'_, AppHandleState>) -> Result<u64, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    Ok(st.auto_lock_secs)
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn evaluate_password(password: String) -> PasswordEvalDto {
    let pw = Zeroizing::new(password);
    let length = pw.chars().count();
    if pw.is_empty() {
        return PasswordEvalDto {
            score: 0,
            length: 0,
            meets_policy: false,
            hint: format!("Mindestens {MIN_PASSWORD_LENGTH} Zeichen erforderlich"),
        };
    }
    let est = zxcvbn::zxcvbn(&pw, &[]);
    let score = u8::from(est.score());
    let meets_policy = length >= MIN_PASSWORD_LENGTH && score >= 4;
    let hint = match (score, length >= MIN_PASSWORD_LENGTH) {
        (4, true) => "Hervorragend (4/4) — erfüllt alle Sicherheitsanforderungen".to_owned(),
        (_, false) => format!(
            "Noch {} Zeichen bis zur Mindestlänge ({MIN_PASSWORD_LENGTH})",
            MIN_PASSWORD_LENGTH - length
        ),
        (3, true) => "Fast perfekt (3/4) — noch 1–2 Wörter oder Sonderzeichen ergänzen".to_owned(),
        _ => "Zu leicht erratbar — nutze eine längere Passphrase".to_owned(),
    };
    PasswordEvalDto {
        score,
        length,
        meets_policy,
        hint,
    }
}

#[tauri::command]
fn suggest_passphrase(words: usize) -> Result<String, String> {
    let count = words.clamp(5, 12);
    let phrase = generate_diceware_passphrase(count, "-").map_err(|e| e.to_string())?;
    Ok(phrase.as_str().to_owned())
}

#[tauri::command]
async fn create_vault(
    master_password: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppHandleState>,
) -> Result<CreatedVaultDto, String> {
    let (vault_path, key_path) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if st.vault_path.exists() {
            return Err("Es existiert bereits ein Vault an diesem Speicherort.".to_owned());
        }
        (st.vault_path.clone(), st.key_path.clone())
    };

    let mp = MasterPassword::new(master_password);
    validate_master_password(&mp, &[]).map_err(|e| e.to_string())?;

    let vp_clone = vault_path.clone();
    let kp_clone = key_path.clone();

    let (unlocked, secret_key, secret_key_text, recovery_code_text, kdf_summary) =
        tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
            let params = KdfParams::calibrate().map_err(|e| e.to_string())?;
            let (unlocked, secret_key, recovery_code, vault_file) =
                UnlockedVault::create(&mp, params, true).map_err(|e| e.to_string())?;
            save_vault_atomic(&vp_clone, &vault_file).map_err(|e| e.to_string())?;
            save_secret_key_file(&kp_clone, &secret_key).map_err(|e| e.to_string())?;

            let kdf_summary = format!(
                "Argon2id · {} MiB RAM · {} Iterationen · {} Lanes",
                params.memory_kib / 1024,
                params.iterations,
                params.parallelism
            );
            let sk_text = secret_key.to_formatted();
            Ok((
                unlocked,
                secret_key,
                sk_text,
                recovery_code.map(|r| r.to_formatted()),
                kdf_summary,
            ))
        })
        .await
        .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    {
        let mut st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        let privacy_shield = st.is_pro() && unlocked.payload().metadata.privacy_shield;
        let _ = window.set_content_protected(privacy_shield);
        for w in unlocked.lock_warnings() {
            st.warnings.push(w.clone());
        }
        st.cached_vault_id = Some(unlocked.header().vault_id);
        st.auto_lock_secs = unlocked.payload().metadata.auto_lock_secs;
        st.privacy_shield = privacy_shield;
        st.dead_mans_switch = unlocked.payload().metadata.dead_mans_switch;
        st.active_secret_key = Some(secret_key);
        st.vault = Some(unlocked);
        st.last_activity = Instant::now();
    }

    Ok(CreatedVaultDto {
        secret_key: secret_key_text.as_str().to_owned(),
        recovery_code: recovery_code_text.map(|r| r.as_str().to_owned()),
        kdf_summary,
        vault_path: vault_path.display().to_string(),
        key_path: key_path.display().to_string(),
    })
}

#[tauri::command]
async fn unlock_vault(
    master_password: String,
    secret_key_manual: Option<String>,
    window: tauri::WebviewWindow,
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    let (vault_path, key_path, usb_required) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        let req = st.usb_binding.as_ref().is_some_and(|b| b.require_usb);
        (st.vault_path.clone(), st.key_path.clone(), req)
    };

    let mp = MasterPassword::new(master_password);
    let manual_sk = secret_key_manual.map(Zeroizing::new);

    let (unlocked, used_secret_key, used_usb_key) = tauri::async_runtime::spawn_blocking(
        move || -> Result<(UnlockedVault, SecretKey, Option<DetectedUsbKey>), String> {
            let mut bf = BruteForceGuard::load_for_vault(&vault_path).map_err(|e| e.to_string())?;
            bf.check_allowed().map_err(|e| e.to_string())?;

            let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;

            // Resolution order:
            // 1. Plugged-in matching Aegis USB Hardware Key (enables Dead-Man's Switch!)
            // 2. Local vault.key (Standard Mode / Portable Mode)
            // 3. Manual emergency 128-bit Secret Key input
            let (secret_key, used_usb) =
                if let Some((usb_meta, usb_sk)) = scan_for_matching_usb_key(&vault_file.header.vault_id) {
                    (usb_sk, Some(usb_meta))
                } else if key_path.exists() {
                    let sk = load_secret_key_file(&key_path).map_err(|e| e.to_string())?;
                    (sk, None)
                } else if let Some(raw) = manual_sk.as_deref().filter(|s| !s.trim().is_empty()) {
                    let sk = SecretKey::parse_formatted(raw).map_err(|e| e.to_string())?;
                    (sk, None)
                } else if usb_required {
                    return Err(
                        "Aegis-USB-Hardware-Key nicht erkannt. Bitte USB-Stick einstecken (oder Notfall-Secret-Key manuell eingeben)."
                            .to_owned(),
                    );
                } else {
                    return Err(
                        "128-Bit Secret Key erforderlich (vault.key nicht gefunden).".to_owned(),
                    );
                };

            match UnlockedVault::open(&vault_file, &mp, &secret_key) {
                Ok(v) => {
                    let _ = bf.record_success();
                    Ok((v, secret_key, used_usb))
                }
                Err(VaultError::AuthenticationFailed) => {
                    let delay = bf.record_failure().unwrap_or(0);
                    let attempts = bf.failed_attempts();
                    let panic_limit = load_panic_wipe_attempts(&vault_path);
                    if panic_limit > 0 && attempts >= panic_limit && key_path.exists() {
                        let _ = secure_delete_file(&key_path);
                        return Err(format!(
                            "PANIC-ERASE ausgelöst nach {attempts} Fehlversuchen: Lokaler Secret Key (vault.key) wurde sicher geschreddert. Nur Ihr USB-Hardware-Key, Notfall-PDF oder 2-von-3-Shamir-Anteile können den Vault wieder öffnen."
                        ));
                    }
                    if delay > 0 {
                        Err(format!(
                            "Falsches Master-Passwort oder falscher Secret Key (Versuch {attempts}). Nächster Versuch in {delay}s."
                        ))
                    } else {
                        Err("Falsches Master-Passwort oder falscher Secret Key.".to_owned())
                    }
                }
                Err(e) => Err(e.to_string()),
            }
        },
    )
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    let privacy_shield = st.is_pro() && unlocked.payload().metadata.privacy_shield;
    let _ = window.set_content_protected(privacy_shield);
    for w in unlocked.lock_warnings() {
        if !st.warnings.contains(w) {
            st.warnings.push(w.clone());
        }
    }
    st.cached_vault_id = Some(unlocked.header().vault_id);
    st.auto_lock_secs = unlocked.payload().metadata.auto_lock_secs;
    st.privacy_shield = privacy_shield;
    st.dead_mans_switch = st
        .usb_binding
        .as_ref()
        .map_or(unlocked.payload().metadata.dead_mans_switch, |b| b.dead_mans_switch);
    st.active_secret_key = Some(used_secret_key);
    st.active_usb_key = used_usb_key;
    st.vault = Some(unlocked);
    st.last_activity = Instant::now();
    Ok(build_status(&st))
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn lock_vault(state: State<'_, AppHandleState>) -> Result<StatusDto, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.lock_and_zeroize();
    Ok(build_status(&st))
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn list_entries(
    query: String,
    tag: Option<String>,
    favorites_only: bool,
    totp_only: bool,
    state: State<'_, AppHandleState>,
) -> Result<Vec<EntrySummaryDto>, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let Some(ref v) = st.vault else {
        return Err("Vault ist gesperrt.".to_owned());
    };

    let mut list: Vec<EntrySummaryDto> = v
        .payload()
        .search(&query, tag.as_deref(), favorites_only)
        .into_iter()
        .filter(|e| !totp_only || e.totp_secret.is_some())
        .map(|e| EntrySummaryDto {
            id: e.id_hex(),
            title: e.title.clone(),
            username: e.username.clone(),
            url: e.url.clone(),
            tags: e.tags.clone(),
            favorite: e.favorite,
            has_totp: e.totp_secret.is_some(),
            updated_at: e.updated_at,
        })
        .collect();

    list.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    Ok(list)
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn get_entry(id: String, state: State<'_, AppHandleState>) -> Result<EntryDetailDto, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let Some(ref v) = st.vault else {
        return Err("Vault ist gesperrt.".to_owned());
    };
    let entry = v
        .payload()
        .entries
        .iter()
        .find(|e| e.id_hex() == id)
        .ok_or_else(|| "Eintrag nicht gefunden.".to_owned())?;

    let pw_score = if entry.password.is_empty() {
        0
    } else {
        u8::from(zxcvbn::zxcvbn(&entry.password, &[&entry.title, &entry.username]).score())
    };

    let totp = entry.totp_secret.as_deref().and_then(|sec| {
        let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
        generate_totp_code(sec, now).ok().map(|(code, rem)| TotpDto {
            code: code.as_str().to_owned(),
            remaining_secs: rem,
        })
    });

    Ok(EntryDetailDto {
        id: entry.id_hex(),
        title: entry.title.clone(),
        username: entry.username.clone(),
        password: entry.password.clone(),
        password_score: pw_score,
        url: entry.url.clone(),
        notes: entry.notes.clone(),
        tags: entry.tags.clone(),
        has_totp: entry.totp_secret.is_some(),
        totp_secret: entry.totp_secret.clone(),
        totp,
        favorite: entry.favorite,
        created_at: entry.created_at,
        updated_at: entry.updated_at,
        history: entry
            .history
            .iter()
            .rev()
            .map(|h| HistoryItemDto {
                password: h.password.clone(),
                changed_at: h.changed_at,
            })
            .collect(),
    })
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn get_totp(id: String, state: State<'_, AppHandleState>) -> Result<Option<TotpDto>, String> {
    let st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    let Some(ref v) = st.vault else {
        return Ok(None);
    };
    let Some(entry) = v.payload().entries.iter().find(|e| e.id_hex() == id) else {
        return Ok(None);
    };
    let Some(ref sec) = entry.totp_secret else {
        return Ok(None);
    };
    let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
    let (code, remaining_secs) = generate_totp_code(sec, now).map_err(|e| e.to_string())?;
    Ok(Some(TotpDto {
        code: code.as_str().to_owned(),
        remaining_secs,
    }))
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn save_entry(input: SaveEntryInput, state: State<'_, AppHandleState>) -> Result<String, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();

    let title = input.title.trim().to_owned();
    if title.is_empty() {
        return Err("Titel darf nicht leer sein.".to_owned());
    }

    let totp_opt = match input
        .totp_secret
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        Some(raw) if raw.to_ascii_lowercase().starts_with("otpauth://") => {
            let parsed = parse_otpauth_uri(&raw).map_err(|e| e.to_string())?;
            Some(parsed.secret)
        }
        Some(raw) => {
            validate_totp_secret(&raw).map_err(|e| e.to_string())?;
            Some(raw)
        }
        None => None,
    };

    let password_val = if input.password.is_empty() {
        generate_password(GeneratorOptions::default())
            .map_err(|e| e.to_string())?
            .as_str()
            .to_owned()
    } else {
        input.password
    };

    let url_opt = input
        .url
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let notes_opt = input
        .notes
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let tags: Vec<String> = input
        .tags
        .into_iter()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect();

    let id_hex = {
        let Some(ref mut v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        if let Some(existing_id) = input.id.filter(|s| !s.is_empty()) {
            let entry = v
                .payload_mut()
                .entries
                .iter_mut()
                .find(|e| e.id_hex() == existing_id)
                .ok_or_else(|| "Eintrag nicht gefunden.".to_owned())?;
            entry.title = title;
            input.username.trim().clone_into(&mut entry.username);
            entry.set_password(password_val);
            entry.url = url_opt;
            entry.notes = notes_opt;
            entry.tags = tags;
            entry.totp_secret = totp_opt;
            entry.favorite = input.favorite;
            entry.updated_at = current_unix_timestamp();
            entry.id_hex()
        } else {
            let mut entry = VaultEntry::new(title, input.username.trim().to_owned(), password_val)
                .map_err(|e| e.to_string())?;
            entry.url = url_opt;
            entry.notes = notes_opt;
            entry.tags = tags;
            entry.totp_secret = totp_opt;
            entry.favorite = input.favorite;
            let hex = entry.id_hex();
            v.payload_mut()
                .add_entry(entry)
                .map_err(|e| e.to_string())?;
            hex
        }
    };

    st.persist()?;
    Ok(id_hex)
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn toggle_favorite(id: String, state: State<'_, AppHandleState>) -> Result<bool, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let new_state = {
        let Some(ref mut v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        let entry = v
            .payload_mut()
            .entries
            .iter_mut()
            .find(|e| e.id_hex() == id)
            .ok_or_else(|| "Eintrag nicht gefunden.".to_owned())?;
        entry.favorite = !entry.favorite;
        entry.updated_at = current_unix_timestamp();
        entry.favorite
    };
    st.persist()?;
    Ok(new_state)
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn delete_entry(id: String, state: State<'_, AppHandleState>) -> Result<(), String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let vault_path_for_docs = st.vault_path.clone();
    let doc_ids_to_shred = {
        let Some(ref mut v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        let pos = v
            .payload()
            .entries
            .iter()
            .position(|e| e.id_hex() == id)
            .ok_or_else(|| "Eintrag nicht gefunden.".to_owned())?;
        let removed = v.payload_mut().entries.remove(pos);
        v.payload_mut().updated_at = current_unix_timestamp();
        list_attachments_for_entry(&vault_path_for_docs, v.vault_key(), removed.id)
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.doc_id)
            .collect::<Vec<_>>()
    };
    for doc_id in doc_ids_to_shred {
        let _ = delete_encrypted_attachment(&st.vault_path, &doc_id);
    }
    st.attachments_cache = None;
    st.persist()
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn copy_secret(value: String, state: State<'_, AppHandleState>) -> Result<u64, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let secret = Zeroizing::new(value);
    let guard = ClipboardGuard::copy_secret(
        &secret,
        Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
    )
    .map_err(|e| e.to_string())?;
    st.clipboard_guard = Some(guard);
    Ok(DEFAULT_CLIPBOARD_CLEAR_SECS)
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn clear_clipboard_now(state: State<'_, AppHandleState>) -> Result<(), String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    if let Some(guard) = st.clipboard_guard.take() {
        let _ = guard.clear_now();
    }
    Ok(())
}

#[tauri::command]
#[allow(clippy::fn_params_excessive_bools, clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
fn generate_secret(
    diceware: bool,
    length: usize,
    words: usize,
    lowercase: bool,
    uppercase: bool,
    digits: bool,
    symbols: bool,
) -> Result<GeneratedSecretDto, String> {
    if diceware {
        let count = words.clamp(5, 16);
        let value = generate_diceware_passphrase(count, "-").map_err(|e| e.to_string())?;
        // log2(7776) ≈ 12.9248 bits per word
        let entropy_bits = ((count as f64) * 12.9248).round() as u32;
        Ok(GeneratedSecretDto {
            value: value.as_str().to_owned(),
            entropy_bits,
        })
    } else {
        let opts = GeneratorOptions {
            length: length.clamp(12, 128),
            lowercase,
            uppercase,
            digits,
            symbols,
        };
        let value = generate_password(opts).map_err(|e| e.to_string())?;
        let mut pool: usize = 0;
        if opts.lowercase {
            pool += 26;
        }
        if opts.uppercase {
            pool += 26;
        }
        if opts.digits {
            pool += 10;
        }
        if opts.symbols {
            pool += 28;
        }
        let entropy_bits = ((opts.length as f64) * (pool.max(2) as f64).log2()).round() as u32;
        Ok(GeneratedSecretDto {
            value: value.as_str().to_owned(),
            entropy_bits,
        })
    }
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn run_audit(
    max_age_days: Option<u64>,
    state: State<'_, AppHandleState>,
) -> Result<AuditReportDto, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let Some(ref v) = st.vault else {
        return Err("Vault ist gesperrt.".to_owned());
    };
    let report = audit_vault(
        v.payload(),
        max_age_days.unwrap_or(DEFAULT_MAX_PASSWORD_AGE_DAYS),
    )
    .map_err(|e| e.to_string())?;

    let penalty = (report.weak_entries.len() * 18)
        + (report.duplicate_groups.len() * 15)
        + (report.old_entries.len() * 6);
    let security_score = if report.total_entries == 0 {
        100u8
    } else {
        u8::try_from(100usize.saturating_sub(penalty)).unwrap_or(0)
    };

    Ok(AuditReportDto {
        total_entries: report.total_entries,
        security_score,
        weak_entries: report
            .weak_entries
            .into_iter()
            .map(|w| AuditWeakDto {
                id: w.entry_id,
                title: w.title,
                score: w.score,
                length: w.length,
            })
            .collect(),
        duplicate_groups: report
            .duplicate_groups
            .into_iter()
            .map(|g| g.titles)
            .collect(),
        old_entries: report
            .old_entries
            .into_iter()
            .map(|o| AuditOldDto {
                id: o.entry_id,
                title: o.title,
                age_days: o.age_days,
            })
            .collect(),
    })
}

#[tauri::command]
async fn change_master_password(
    current_password: String,
    new_password: String,
    state: State<'_, AppHandleState>,
) -> Result<(), String> {
    let (vault_path, secret_key) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if st.vault.is_none() {
            return Err("Vault ist gesperrt.".to_owned());
        }
        (st.vault_path.clone(), st.clone_secret_key_for_op()?)
    };

    let cur_mp = MasterPassword::new(current_password);
    let new_mp = MasterPassword::new(new_password);
    validate_master_password(&new_mp, &[]).map_err(|e| e.to_string())?;

    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
        let kdf_params = vault_file.header.kdf_params;
        let updated = UnlockedVault::change_master_password(
            &vault_file,
            &cur_mp,
            &new_mp,
            &secret_key,
            kdf_params,
        )
        .map_err(|e| e.to_string())?;
        save_vault_atomic(&vault_path, &updated).map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())?
}

#[tauri::command]
async fn rotate_vault_key(
    master_password: String,
    new_recovery: bool,
    state: State<'_, AppHandleState>,
) -> Result<RotateKeyDto, String> {
    let (vault_path, secret_key) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if st.vault.is_none() {
            return Err("Vault ist gesperrt.".to_owned());
        }
        (st.vault_path.clone(), st.clone_secret_key_for_op()?)
    };

    let mp = MasterPassword::new(master_password);

    let (reopened, key_generation, recovery_code) =
        tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
            let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
            let mut unlocked =
                UnlockedVault::open(&vault_file, &mp, &secret_key).map_err(|e| e.to_string())?;
            let mut old_vk_raw = *unlocked.vault_key().as_bytes();
            let old_vk = VaultKey::from_bytes(&mut old_vk_raw);
            let (rotated, maybe_rec) = unlocked
                .rotate_vault_key(&mp, &secret_key, new_recovery)
                .map_err(|e| e.to_string())?;
            let gen = rotated.header.key_generation;
            save_vault_atomic(&vault_path, &rotated).map_err(|e| e.to_string())?;
            // Seamlessly re-encrypt all Document Safe attachments under the rotated VaultKey.
            let _ = reencrypt_all_attachments(&vault_path, &old_vk, unlocked.vault_key())
                .map_err(|e| e.to_string())?;
            Ok((unlocked, gen, maybe_rec.map(|r| r.to_formatted())))
        })
        .await
        .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    {
        let mut st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        st.vault = Some(reopened);
        st.attachments_cache = None;
        st.last_activity = Instant::now();
    }

    Ok(RotateKeyDto {
        key_generation,
        recovery_code: recovery_code.map(|r| r.as_str().to_owned()),
    })
}

#[tauri::command]
async fn export_encrypted_backup(
    output_path: String,
    export_password: String,
    state: State<'_, AppHandleState>,
) -> Result<String, String> {
    let export_mp = MasterPassword::new(export_password);
    validate_master_password(&export_mp, &[]).map_err(|e| e.to_string())?;

    let payload_snapshot = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        let Some(ref v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        (v.payload().clone(), v.header().kdf_params)
    };

    tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
        let (mut payload, kdf_params) = payload_snapshot;
        payload.metadata.duress_configured = false;
        let (mut temp_vault, export_key, _rec, _init) =
            UnlockedVault::create(&export_mp, kdf_params, false).map_err(|e| e.to_string())?;
        *temp_vault.payload_mut() = payload;
        let file = temp_vault.seal().map_err(|e| e.to_string())?;

        let out = PathBuf::from(&output_path);
        save_vault_atomic(&out, &file).map_err(|e| e.to_string())?;

        let mut key_os = out.as_os_str().to_os_string();
        key_os.push(".key");
        let key_out = PathBuf::from(key_os);
        save_secret_key_file(&key_out, &export_key).map_err(|e| e.to_string())?;

        Ok(key_out.display().to_string())
    })
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())?
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn import_csv_file(
    input_path: String,
    format: String,
    state: State<'_, AppHandleState>,
) -> Result<usize, String> {
    const MAX_CSV_FILE_BYTES: u64 = 32 * 1024 * 1024;
    let path = PathBuf::from(&input_path);
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_CSV_FILE_BYTES {
        return Err("CSV-Datei überschreitet das 32-MiB-Limit.".to_owned());
    }
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let fmt = match format.as_str() {
        "bitwarden" => CsvImportFormat::Bitwarden,
        "keepass" => CsvImportFormat::KeePass,
        _ => CsvImportFormat::Auto,
    };
    let entries = import_csv(&bytes, fmt).map_err(|e| e.to_string())?;
    let count = entries.len();

    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    {
        let Some(ref mut v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        for entry in entries {
            v.payload_mut()
                .add_entry(entry)
                .map_err(|e| e.to_string())?;
        }
    }
    st.persist()?;
    Ok(count)
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn set_auto_lock_secs(secs: u64, state: State<'_, AppHandleState>) -> Result<(), String> {
    let clamped = secs.clamp(30, 3_600);
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.auto_lock_secs = clamped;
    st.last_activity = Instant::now();
    if let Some(ref mut v) = st.vault {
        v.payload_mut().metadata.auto_lock_secs = clamped;
    }
    st.persist()
}

// ============================================================================
// Top-Secret USB Hardware Key, Portable USB, Privacy Shield & Duress Commands
// ============================================================================

#[tauri::command]
#[allow(clippy::cast_precision_loss)]
fn list_usb_drives() -> Vec<UsbDriveDto> {
    list_removable_drives()
        .into_iter()
        .map(|d| {
            let has_aegis_key = d
                .root_path
                .join(USB_KEY_DIR_NAME)
                .join(USB_KEY_FILE_NAME)
                .is_file();
            let has_portable_vault = d
                .root_path
                .join(PORTABLE_DIR_NAME)
                .join("aegis-portable.marker")
                .is_file();
            let fmt_gb = |bytes: u64| {
                if bytes == 0 {
                    "—".to_owned()
                } else {
                    format!("{:.1} GB", (bytes as f64) / 1_073_741_824.0)
                }
            };
            UsbDriveDto {
                root_path: d.root_path.display().to_string(),
                label: d.label,
                filesystem: d.filesystem,
                total_gb: fmt_gb(d.total_bytes),
                free_gb: fmt_gb(d.free_bytes),
                is_removable: d.is_removable,
                has_aegis_key,
                has_portable_vault,
            }
        })
        .collect()
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn provision_usb_key(
    drive_path: String,
    role: String,
    label: String,
    remove_local_key: bool,
    state: State<'_, AppHandleState>,
) -> Result<UsbProvisionResultDto, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.require_pro("USB-Hardware-Key")?;
    st.last_activity = Instant::now();

    let Some(ref v) = st.vault else {
        return Err("Vault muss entsperrt sein, um einen USB-Key einzurichten.".to_owned());
    };
    let vault_id = v.header().vault_id;
    let secret_key = st.clone_secret_key_for_op()?;
    let key_role = if role.eq_ignore_ascii_case("backup") {
        UsbKeyRole::Backup
    } else {
        UsbKeyRole::Primary
    };
    let clean_label = if label.trim().is_empty() {
        if key_role == UsbKeyRole::Backup {
            "Backup-USB-Key".to_owned()
        } else {
            "Haupt-USB-Key".to_owned()
        }
    } else {
        label.trim().to_owned()
    };

    let drive_root = PathBuf::from(&drive_path);
    let key_file_path = write_usb_key(&drive_root, &vault_id, &secret_key, key_role, &clean_label)
        .map_err(|e| e.to_string())?;

    let mut local_key_removed = false;
    // In Portable Mode never delete the stick's own key file!
    if remove_local_key && st.portable_marker.is_none() && st.key_path.exists() {
        secure_delete_file(&st.key_path).map_err(|e| e.to_string())?;
        local_key_removed = true;
    }

    let binding = UsbBindingConfig {
        vault_id_hex: vault_id_to_hex(&vault_id),
        require_usb: local_key_removed || !st.key_path.exists(),
        dead_mans_switch: st.dead_mans_switch,
        label: clean_label.clone(),
    };
    if st.portable_marker.is_none() {
        save_usb_binding(&st.vault_path, &binding).map_err(|e| e.to_string())?;
        st.usb_binding = Some(binding);
    }

    // Activate Dead-Man's Switch monitoring immediately on the newly provisioned primary stick!
    if key_role == UsbKeyRole::Primary || st.active_usb_key.is_none() {
        st.active_usb_key = Some(DetectedUsbKey {
            drive_root,
            key_file_path: key_file_path.clone(),
            vault_id_hex: vault_id_to_hex(&vault_id),
            role: key_role,
            label: clean_label,
            created_at: current_unix_timestamp(),
        });
    }

    Ok(UsbProvisionResultDto {
        key_file_path: key_file_path.display().to_string(),
        local_key_removed,
        status: build_status(&st),
    })
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn restore_local_key_from_usb(state: State<'_, AppHandleState>) -> Result<StatusDto, String> {
    // Zero-Lockout Guarantee: ALWAYS allowed even without Pro license!
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    if st.vault.is_none() {
        return Err("Vault muss entsperrt sein.".to_owned());
    }
    let sk = st.clone_secret_key_for_op()?;
    save_secret_key_file(&st.key_path, &sk).map_err(|e| e.to_string())?;
    remove_usb_binding(&st.vault_path).map_err(|e| e.to_string())?;
    st.usb_binding = None;
    st.active_usb_key = None;
    Ok(build_status(&st))
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn create_portable_usb(
    drive_path: String,
    state: State<'_, AppHandleState>,
) -> Result<String, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.require_pro("Portable Top-Secret-USB")?;
    st.last_activity = Instant::now();

    let secret_key = st.clone_secret_key_for_op()?;
    let (sealed, active_vk_raw) = {
        let Some(ref mut v) = st.vault else {
            return Err("Vault muss entsperrt sein, um einen Portablen USB-Stick zu erstellen.".to_owned());
        };
        let raw = *v.vault_key().as_bytes();
        (v.seal().map_err(|e| e.to_string())?, raw)
    };
    let mut vk_bytes = active_vk_raw;
    let active_vk = VaultKey::from_bytes(&mut vk_bytes);

    let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let drive_root = PathBuf::from(&drive_path);
    let portable_dir = core_create_portable_usb(&drive_root, &current_exe, &sealed, &secret_key)
        .map_err(|e| e.to_string())?;

    // Copy active license.key onto the portable stick as well so Pro features work on the go!
    let src_lic = vault_core::license_path_for(&st.vault_path);
    if src_lic.is_file() {
        let _ = std::fs::copy(src_lic, portable_dir.join(vault_core::LICENSE_FILE_NAME));
    }

    // Copy only Document Safe attachments authenticated by the active VaultKey (Duress-stealth safe!).
    let portable_vault_path = portable_dir.join("vault.aegis");
    let _ = copy_matching_attachments(&st.vault_path, &portable_vault_path, &active_vk);

    Ok(portable_dir.display().to_string())
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn set_privacy_shield(
    enabled: bool,
    window: tauri::WebviewWindow,
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if enabled {
            st.require_pro("Windows Privacy Shield")?;
        }
    }

    window
        .set_content_protected(enabled)
        .map_err(|e| format!("Privacy Shield konnte nicht umgeschaltet werden: {e}"))?;

    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.privacy_shield = enabled;
    st.last_activity = Instant::now();
    if let Some(ref mut v) = st.vault {
        v.payload_mut().metadata.privacy_shield = enabled;
        st.persist()?;
    }
    Ok(build_status(&st))
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn set_dead_mans_switch(
    enabled: bool,
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    if enabled {
        st.require_pro("Dead-Man's Switch")?;
    }
    st.dead_mans_switch = enabled;
    st.last_activity = Instant::now();

    if let Some(ref mut binding) = st.usb_binding {
        binding.dead_mans_switch = enabled;
        let binding_clone = binding.clone();
        let _ = save_usb_binding(&st.vault_path, &binding_clone);
    }

    if let Some(ref mut v) = st.vault {
        v.payload_mut().metadata.dead_mans_switch = enabled;
        st.persist()?;
    }
    Ok(build_status(&st))
}

#[tauri::command]
async fn configure_duress_vault(
    current_password: String,
    duress_password: String,
    populate_decoys: bool,
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    let (vault_path, secret_key, is_duress) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        st.require_pro("Tarn-Tresor (Duress Vault)")?;
        let Some(ref v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        (
            st.vault_path.clone(),
            st.clone_secret_key_for_op()?,
            v.is_duress_mode(),
        )
    };

    if is_duress {
        return Err("Master-Passwort ist nicht korrekt.".to_owned());
    }

    let cur_mp = MasterPassword::new(current_password);
    let dur_mp = MasterPassword::new(duress_password);
    validate_master_password(&dur_mp, &[]).map_err(|e| e.to_string())?;

    let decoy_entries = if populate_decoys {
        build_realistic_decoy_entries()?
    } else {
        Vec::new()
    };

    let reopened = tauri::async_runtime::spawn_blocking(move || -> Result<UnlockedVault, String> {
        let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
        let mut unlocked =
            UnlockedVault::open(&vault_file, &cur_mp, &secret_key).map_err(|e| e.to_string())?;
        let updated = unlocked
            .configure_duress_vault(&cur_mp, &dur_mp, &secret_key, decoy_entries)
            .map_err(|e| e.to_string())?;
        save_vault_atomic(&vault_path, &updated).map_err(|e| e.to_string())?;
        Ok(unlocked)
    })
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.vault = Some(reopened);
    st.last_activity = Instant::now();
    Ok(build_status(&st))
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn remove_duress_vault(state: State<'_, AppHandleState>) -> Result<StatusDto, String> {
    // Zero-Lockout Guarantee: removing Duress is always permitted.
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let updated = {
        let Some(ref mut v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        v.remove_duress_vault().map_err(|e| e.to_string())?
    };
    save_vault_atomic(&st.vault_path, &updated).map_err(|e| e.to_string())?;
    Ok(build_status(&st))
}

// ============================================================================
// v1.0.0 Commercial Open-Core Licensing, GUI Recovery, Backup Restore & HIBP
// ============================================================================

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn activate_license(
    license_key: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    let pubkey = active_license_pubkey();
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    let info = save_license_file(&st.vault_path, &license_key, &pubkey)
        .map_err(|e| format!("Lizenzschlüssel ungültig: {e}"))?;
    st.license = Some(info);
    st.privacy_shield = true;
    let _ = window.set_content_protected(true);
    Ok(build_status(&st))
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn deactivate_license(
    window: tauri::WebviewWindow,
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    remove_license_file(&st.vault_path).map_err(|e| e.to_string())?;
    st.license = None;
    st.privacy_shield = false;
    let _ = window.set_content_protected(false);
    Ok(build_status(&st))
}

#[tauri::command]
async fn recover_vault_with_code(
    recovery_code: String,
    new_master_password: String,
    secret_key_manual: Option<String>,
    window: tauri::WebviewWindow,
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    let (vault_path, key_path) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        (st.vault_path.clone(), st.key_path.clone())
    };

    let rec = RecoveryCode::parse_formatted(&recovery_code).map_err(|e| e.to_string())?;
    let new_mp = MasterPassword::new(new_master_password);
    validate_master_password(&new_mp, &[]).map_err(|e| e.to_string())?;
    let manual_sk = secret_key_manual.map(Zeroizing::new);

    let (unlocked, used_secret_key, used_usb) = tauri::async_runtime::spawn_blocking(
        move || -> Result<(UnlockedVault, SecretKey, Option<DetectedUsbKey>), String> {
            let mut bf = BruteForceGuard::load_for_vault(&vault_path).map_err(|e| e.to_string())?;
            bf.check_allowed().map_err(|e| e.to_string())?;

            let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
            let (secret_key, used_usb) =
                if let Some((usb_meta, usb_sk)) = scan_for_matching_usb_key(&vault_file.header.vault_id) {
                    (usb_sk, Some(usb_meta))
                } else if key_path.exists() {
                    (load_secret_key_file(&key_path).map_err(|e| e.to_string())?, None)
                } else if let Some(raw) = manual_sk.as_deref().filter(|s| !s.trim().is_empty()) {
                    (SecretKey::parse_formatted(raw).map_err(|e| e.to_string())?, None)
                } else {
                    return Err("128-Bit Secret Key erforderlich (USB-Stick oder manuelle Eingabe).".to_owned());
                };

            let kdf_params = vault_file.header.kdf_params;
            match UnlockedVault::recover_with_code(
                &vault_file,
                &rec,
                &new_mp,
                &secret_key,
                kdf_params,
            ) {
                Ok((unlocked, updated_file)) => {
                    save_vault_atomic(&vault_path, &updated_file).map_err(|e| e.to_string())?;
                    let _ = bf.record_success();
                    Ok((unlocked, secret_key, used_usb))
                }
                Err(VaultError::AuthenticationFailed) => {
                    let delay = bf.record_failure().unwrap_or(0);
                    if delay > 0 {
                        Err(format!("Ungültiger Recovery-Code. Nächster Versuch in {delay}s."))
                    } else {
                        Err("Ungültiger Recovery-Code.".to_owned())
                    }
                }
                Err(e) => Err(e.to_string()),
            }
        },
    )
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    let shield_active = st.is_pro() && unlocked.payload().metadata.privacy_shield;
    let _ = window.set_content_protected(shield_active);
    st.privacy_shield = shield_active;
    st.cached_vault_id = Some(unlocked.header().vault_id);
    st.auto_lock_secs = unlocked.payload().metadata.auto_lock_secs;
    st.active_secret_key = Some(used_secret_key);
    st.active_usb_key = used_usb;
    st.vault = Some(unlocked);
    st.last_activity = Instant::now();
    Ok(build_status(&st))
}

#[tauri::command]
async fn import_encrypted_backup(
    backup_path: String,
    key_path: String,
    export_password: String,
    state: State<'_, AppHandleState>,
) -> Result<usize, String> {
    {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if st.vault.is_none() {
            return Err("Vault muss entsperrt sein.".to_owned());
        }
    }

    let exp_mp = MasterPassword::new(export_password);
    let bp = PathBuf::from(&backup_path);
    let kp = PathBuf::from(&key_path);

    let imported_entries =
        tauri::async_runtime::spawn_blocking(move || -> Result<Vec<VaultEntry>, String> {
            let export_file = load_vault_file(&bp).map_err(|e| e.to_string())?;
            let export_sk = load_secret_key_file(&kp).map_err(|e| e.to_string())?;
            let opened =
                UnlockedVault::open(&export_file, &exp_mp, &export_sk).map_err(|e| e.to_string())?;
            Ok(opened.payload().entries.clone())
        })
        .await
        .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    let count = imported_entries.len();
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    {
        let Some(ref mut v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        for entry in imported_entries {
            v.payload_mut()
                .add_entry(entry)
                .map_err(|e| e.to_string())?;
        }
    }
    st.persist()?;
    Ok(count)
}

#[tauri::command]
async fn get_emergency_kit(
    master_password: String,
    state: State<'_, AppHandleState>,
) -> Result<EmergencyKitDto, String> {
    let (vault_path, secret_key) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if st.vault.is_none() {
            return Err("Vault ist gesperrt.".to_owned());
        }
        (st.vault_path.clone(), st.clone_secret_key_for_op()?)
    };

    let mp = MasterPassword::new(master_password);
    tauri::async_runtime::spawn_blocking(move || -> Result<EmergencyKitDto, String> {
        let vf = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
        let unlocked = UnlockedVault::open(&vf, &mp, &secret_key).map_err(|e| e.to_string())?;
        if unlocked.is_duress_mode() {
            return Err("Falsches Master-Passwort.".to_owned());
        }
        let params = vf.header.kdf_params;
        Ok(EmergencyKitDto {
            vault_id_hex: vault_id_to_hex(&vf.header.vault_id),
            key_generation: vf.header.key_generation,
            secret_key: secret_key.to_formatted().as_str().to_owned(),
            vault_path: vault_path.display().to_string(),
            kdf_summary: format!(
                "Argon2id · {} MiB RAM · {} Iterationen · {} Lanes",
                params.memory_kib / 1024,
                params.iterations,
                params.parallelism
            ),
        })
    })
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())?
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn open_entry_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("URL ist leer / URL is empty.".to_owned());
    }
    let normalized = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_owned()
    } else if !trimmed.contains("://") && !trimmed.contains(':') && trimmed.contains('.') {
        format!("https://{trimmed}")
    } else {
        return Err(
            "Nur https:// oder http:// URLs erlaubt / Only https:// or http:// URLs are allowed."
                .to_owned(),
        );
    };
    if normalized
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>'))
    {
        return Err("URL enthält unzulässige Zeichen / URL contains invalid characters.".to_owned());
    }

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", &normalized])
            .spawn()
            .map_err(|e| format!("Browser konnte nicht geöffnet werden: {e}"))?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&normalized)
            .spawn()
            .map_err(|e| format!("Browser konnte nicht geöffnet werden: {e}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&normalized)
            .spawn()
            .map_err(|e| format!("Browser konnte nicht geöffnet werden: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
async fn run_breach_check(
    state: State<'_, AppHandleState>,
) -> Result<Vec<GuiBreachFinding>, String> {
    let payload_snapshot = {
        let mut st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        st.last_activity = Instant::now();
        let Some(ref v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        v.payload().clone()
    };

    tauri::async_runtime::spawn_blocking(move || check_vault_breaches_gui(&payload_snapshot))
        .await
        .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())?
}

#[tauri::command]
async fn check_for_updates() -> Result<UpdateCheckDto, String> {
    tauri::async_runtime::spawn_blocking(check_latest_release)
        .await
        .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())?
}

#[tauri::command]
async fn install_verified_update(
    asset_url: String,
    sha256sums_url: String,
    app_handle: tauri::AppHandle,
    state: State<'_, AppHandleState>,
) -> Result<UpdateInstallDto, String> {
    let portable_mode = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        st.portable_marker.is_some()
    };

    let result = tauri::async_runtime::spawn_blocking(move || {
        download_and_verify_update(&asset_url, &sha256sums_url, portable_mode)
    })
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    if result.launched_installer {
        // Lock & zeroize all keys before letting the Windows NSIS installer upgrade in-place.
        if let Ok(mut guard) = state.lock() {
            guard.lock_and_zeroize();
        }
        let handle = app_handle.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(450));
            handle.exit(0);
        });
    }

    Ok(result)
}

// ============================================================================
// v1.2.0 Auto-Type, Offline 2FA QR, Document Safe, Shamir 2-of-3, Panic-Erase & Sync
// ============================================================================

fn parse_entry_id_hex(id_hex: &str) -> Result<[u8; 16], String> {
    let raw = data_encoding::HEXLOWER
        .decode(id_hex.trim().to_ascii_lowercase().as_bytes())
        .map_err(|_| "Ungültige Eintrags-ID.".to_owned())?;
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| "Eintrags-ID muss exakt 16 Bytes lang sein.".to_owned())?;
    Ok(arr)
}

#[tauri::command]
async fn auto_type_entry(
    id: String,
    press_enter: bool,
    window: tauri::WebviewWindow,
    state: State<'_, AppHandleState>,
) -> Result<(), String> {
    let (username, password) = {
        let mut st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        st.last_activity = Instant::now();
        let Some(ref v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        let entry = v
            .payload()
            .entries
            .iter()
            .find(|e| e.id_hex() == id)
            .ok_or_else(|| "Eintrag nicht gefunden.".to_owned())?;
        (
            Zeroizing::new(entry.username.clone()),
            Zeroizing::new(entry.password.clone()),
        )
    };

    // Yield focus back to the previous window (browser/app) before typing!
    let _ = window.minimize();

    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        std::thread::sleep(Duration::from_millis(350));
        auto_type_credentials(&username, &password, press_enter).map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())?
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn import_totp_qr(input: String, is_file_path: bool) -> Result<ParsedTotpDto, String> {
    const MAX_QR_FILE_BYTES: u64 = 4 * 1024 * 1024;
    let parsed = if is_file_path {
        let path = PathBuf::from(input.trim());
        let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
        if meta.len() > MAX_QR_FILE_BYTES {
            return Err("QR-PNG überschreitet das 4-MiB-Limit.".to_owned());
        }
        let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
        decode_totp_qr_png(&bytes).map_err(|e| e.to_string())?
    } else {
        parse_otpauth_uri(&input).map_err(|e| e.to_string())?
    };

    Ok(ParsedTotpDto {
        issuer: parsed.issuer,
        account: parsed.account,
        secret: parsed.secret,
    })
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn list_entry_attachments(
    entry_id: String,
    state: State<'_, AppHandleState>,
) -> Result<Vec<AttachmentMeta>, String> {
    let _ = parse_entry_id_hex(&entry_id)?;
    let clean_key = entry_id.trim().to_ascii_lowercase();
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    if st.vault.is_none() {
        return Err("Vault ist gesperrt.".to_owned());
    }
    if st.attachments_cache.is_none() {
        let vault_path = st.vault_path.clone();
        let all = {
            let Some(ref v) = st.vault else {
                return Err("Vault ist gesperrt.".to_owned());
            };
            list_all_attachments(&vault_path, v.vault_key()).map_err(|e| e.to_string())?
        };
        let mut index: HashMap<String, Vec<AttachmentMeta>> = HashMap::new();
        for item in all {
            index.entry(item.entry_id.clone()).or_default().push(item);
        }
        st.attachments_cache = Some(index);
    }
    Ok(st
        .attachments_cache
        .as_ref()
        .and_then(|map| map.get(&clean_key))
        .cloned()
        .unwrap_or_default())
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn add_entry_attachment(
    entry_id: String,
    file_path: String,
    state: State<'_, AppHandleState>,
) -> Result<AttachmentMeta, String> {
    let entry_bytes = parse_entry_id_hex(&entry_id)?;
    let path = PathBuf::from(file_path.trim());
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if meta.len() > u64::try_from(MAX_ATTACHMENT_BYTES).unwrap_or(u64::MAX) {
        return Err(format!(
            "Datei überschreitet das maximale Limit von {} MiB.",
            MAX_ATTACHMENT_BYTES / (1024 * 1024)
        ));
    }
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("document.bin")
        .to_owned();
    let content = Zeroizing::new(std::fs::read(&path).map_err(|e| e.to_string())?);

    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.require_pro("Dokumenten-Tresor (Dateianhänge)")?;
    st.last_activity = Instant::now();
    let vault_path = st.vault_path.clone();
    let saved = {
        let Some(ref v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        save_encrypted_attachment(&vault_path, v.vault_key(), entry_bytes, &filename, &content)
            .map_err(|e| e.to_string())?
    };
    st.attachments_cache = None;
    Ok(saved)
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn export_entry_attachment(
    doc_id: String,
    output_path: String,
    state: State<'_, AppHandleState>,
) -> Result<String, String> {
    // Zero-Lockout Guarantee: exporting your own encrypted files is ALWAYS allowed!
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let Some(ref v) = st.vault else {
        return Err("Vault ist gesperrt.".to_owned());
    };
    let (filename, content) =
        read_encrypted_attachment(&st.vault_path, v.vault_key(), &doc_id)
            .map_err(|e| e.to_string())?;
    let out_path = PathBuf::from(output_path.trim());
    std::fs::write(&out_path, content.as_slice()).map_err(|e| e.to_string())?;
    Ok(filename)
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn delete_entry_attachment(
    doc_id: String,
    state: State<'_, AppHandleState>,
) -> Result<(), String> {
    // Zero-Lockout Guarantee: deleting attachments is ALWAYS allowed!
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    if st.vault.is_none() {
        return Err("Vault ist gesperrt.".to_owned());
    }
    delete_encrypted_attachment(&st.vault_path, &doc_id).map_err(|e| e.to_string())?;
    st.attachments_cache = None;
    Ok(())
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn generate_shamir_shares(
    threshold: u8,
    total: u8,
    state: State<'_, AppHandleState>,
) -> Result<Vec<ShamirShareDto>, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.require_pro("Notfall-Erbe (Shamir 2-von-3)")?;
    st.last_activity = Instant::now();
    if st.vault.is_none() {
        return Err("Vault muss entsperrt sein.".to_owned());
    }
    let sk = st.clone_secret_key_for_op()?;
    let shares = split_secret_key(&sk, threshold, total).map_err(|e| e.to_string())?;
    Ok(shares
        .into_iter()
        .map(|s| ShamirShareDto {
            index: s.index,
            threshold: s.threshold,
            total: s.total,
            formatted: s.formatted,
        })
        .collect())
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn combine_shamir_shares(shares: Vec<String>) -> Result<String, String> {
    // Zero-Lockout Guarantee: reconstructing your Secret Key works even on Lockscreen without Pro!
    let cleaned: Vec<String> = shares
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let recovered = combine_secret_key_shares(&cleaned).map_err(|e| e.to_string())?;
    Ok(recovered.to_formatted().as_str().to_owned())
}

#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
fn set_panic_wipe_attempts(
    attempts: u32,
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    if attempts > 0 {
        st.require_pro("Panic-Erase (Selbstzerstörung)")?;
    }
    st.last_activity = Instant::now();
    save_panic_wipe_attempts(&st.vault_path, attempts).map_err(|e| e.to_string())?;
    Ok(build_status(&st))
}

#[tauri::command]
async fn merge_external_vault(
    backup_path: String,
    key_path: String,
    password: String,
    state: State<'_, AppHandleState>,
) -> Result<MergeSummary, String> {
    {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if st.vault.is_none() {
            return Err("Vault muss entsperrt sein.".to_owned());
        }
    }

    let mp = MasterPassword::new(password);
    let bp = PathBuf::from(&backup_path);
    let kp = PathBuf::from(&key_path);

    let incoming_payload = tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
        let vf = load_vault_file(&bp).map_err(|e| e.to_string())?;
        let sk = load_secret_key_file(&kp).map_err(|e| e.to_string())?;
        let opened = UnlockedVault::open(&vf, &mp, &sk).map_err(|e| e.to_string())?;
        Ok(opened.payload().clone())
    })
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    st.last_activity = Instant::now();
    let summary = {
        let Some(ref mut v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        merge_vault_payloads(v.payload_mut(), &incoming_payload).map_err(|e| e.to_string())?
    };
    st.persist()?;
    Ok(summary)
}

fn build_realistic_decoy_entries() -> Result<Vec<VaultEntry>, String> {
    let specs = [
        (
            "Heim-WLAN (FRITZ!Box)",
            "WLAN-Gast",
            Some("http://fritz.box"),
            &["privat", "wlan"][..],
        ),
        (
            "Streaming Plus",
            "familie.account@mail.de",
            Some("https://streaming.example.de"),
            &["streaming"][..],
        ),
        (
            "Online-Buchladen",
            "leser2026@mail.de",
            Some("https://books.example.de"),
            &["shopping"][..],
        ),
    ];
    let mut out = Vec::with_capacity(specs.len());
    for (title, user, url, tags) in specs {
        let pw = generate_password(GeneratorOptions {
            length: 18,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        })
        .map_err(|e| e.to_string())?;
        let mut entry = VaultEntry::new(title.to_owned(), user.to_owned(), pw.as_str().to_owned())
            .map_err(|e| e.to_string())?;
        entry.url = url.map(str::to_owned);
        entry.tags = tags.iter().map(|t| (*t).to_owned()).collect();
        out.push(entry);
    }
    Ok(out)
}

fn create_ephemeral_webview_dir() -> Option<PathBuf> {
    use std::fmt::Write as _;
    let mut rand = [0u8; 8];
    fill_random(&mut rand).ok()?;
    let mut hex = String::with_capacity(16);
    for b in rand {
        let _ = write!(&mut hex, "{b:02x}");
    }
    let dir = std::env::temp_dir().join(format!("aegis-portable-{hex}"));
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

enum WatchdogEvent {
    None,
    AutoLocked,
    UsbPulled,
    UsbStatusChanged(Option<UsbKeyBadgeDto>),
}

#[allow(clippy::too_many_lines)]
fn main() {
    install_secure_panic_hook();
    let startup_warning = disable_core_dumps()
        .err()
        .map(|e| format!("Sicherheitswarnung: {e}"));

    let portable = std::env::current_exe()
        .ok()
        .and_then(|exe| detect_portable_mode(&exe));

    let (vault_path, key_path, portable_marker, ephemeral_webview_dir) = if let Some(p) = portable {
        let ephem = create_ephemeral_webview_dir();
        (p.vault_path, p.key_path, Some(p.marker_path), ephem)
    } else {
        let vp = default_vault_path();
        let kp = default_key_path(&vp);
        (vp, kp, None, None)
    };

    let ephem_for_setup = ephemeral_webview_dir.clone();
    let shared: AppHandleState = Arc::new(Mutex::new(SharedState::new(
        vault_path,
        key_path,
        portable_marker,
        ephemeral_webview_dir,
        startup_warning,
    )));
    let initial_shield = shared
        .lock()
        .is_ok_and(|s| s.privacy_shield && s.is_pro());
    let watchdog_state = Arc::clone(&shared);
    let tray_state = Arc::clone(&shared);
    let exit_state = Arc::clone(&shared);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(shared)
        .setup(move |app| {
            // Create main window programmatically so Portable Mode uses an ephemeral
            // WebView2 data directory and Pro Privacy Shield applies from frame 1.
            if let Some(win_cfg) = app.config().app.windows.first() {
                let mut builder = WebviewWindowBuilder::from_config(app, win_cfg)?;
                if let Some(ref dir) = ephem_for_setup {
                    builder = builder.data_directory(dir.clone());
                }
                let window = builder.content_protected(initial_shield).build()?;
                let _ = window.set_content_protected(initial_shield);
            }

            // Native System Tray Icon (Open / Lock Now / Quit)
            if let (Ok(show_item), Ok(lock_item), Ok(quit_item)) = (
                MenuItem::with_id(app, "tray_show", "Aegis Vault öffnen / Open", true, None::<&str>),
                MenuItem::with_id(app, "tray_lock", "Sofort sperren / Lock Now", true, None::<&str>),
                MenuItem::with_id(app, "tray_quit", "Beenden / Quit", true, None::<&str>),
            ) {
                if let Ok(tray_menu) = Menu::with_items(app, &[&show_item, &lock_item, &quit_item]) {
                    let tray_st = Arc::clone(&tray_state);
                    let mut tray_builder = TrayIconBuilder::new()
                        .tooltip("Aegis Vault — Zero-Knowledge")
                        .menu(&tray_menu)
                        .on_menu_event(move |app_handle, event| match event.id.as_ref() {
                            "tray_show" => {
                                if let Some(win) = app_handle.get_webview_window("main") {
                                    let _ = win.unminimize();
                                    let _ = win.show();
                                    let _ = win.set_focus();
                                }
                            }
                            "tray_lock" => {
                                if let Ok(mut guard) = tray_st.lock() {
                                    guard.lock_and_zeroize();
                                }
                                let _ = app_handle.emit("vault-auto-locked", ());
                            }
                            "tray_quit" => {
                                if let Ok(mut guard) = tray_st.lock() {
                                    guard.lock_and_zeroize();
                                }
                                app_handle.exit(0);
                            }
                            _ => {}
                        })
                        .on_tray_icon_event(|tray, event| {
                            if let TrayIconEvent::Click {
                                button: MouseButton::Left,
                                button_state: MouseButtonState::Up,
                                ..
                            } = event
                            {
                                if let Some(win) = tray.app_handle().get_webview_window("main") {
                                    let _ = win.unminimize();
                                    let _ = win.show();
                                    let _ = win.set_focus();
                                }
                            }
                        });
                    if let Some(icon) = app.default_window_icon() {
                        tray_builder = tray_builder.icon(icon.clone());
                    }
                    let _ = tray_builder.build(app);
                }
            }

            // 500 ms security watchdog: Auto-Lock + Dead-Man's Switch + Lockscreen USB Auto-Detect.
            let handle = app.handle().clone();
            let st = Arc::clone(&watchdog_state);
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_millis(500));

                // Extract lightweight snapshot without holding the mutex across filesystem scans.
                let snapshot = {
                    let Ok(guard) = st.lock() else {
                        continue;
                    };
                    (
                        guard.vault.is_some(),
                        guard.auto_lock_secs,
                        guard.last_activity,
                        guard.dead_mans_switch,
                        guard.portable_marker.clone(),
                        guard.active_usb_key.clone(),
                        guard.cached_vault_id,
                        guard.detected_usb_on_lock.clone(),
                    )
                };

                let (
                    is_unlocked,
                    auto_lock_secs,
                    last_activity,
                    dms_enabled,
                    portable_marker,
                    active_usb_key,
                    cached_vault_id,
                    prev_detected_usb,
                ) = snapshot;

                let event = if is_unlocked {
                    // 1. Dead-Man's Switch check (highest priority: < 500 ms lock on USB pull!)
                    let usb_pulled = if dms_enabled {
                        if let Some(ref marker) = portable_marker {
                            !marker.is_file()
                        } else if let Some(ref uk) = active_usb_key {
                            !is_usb_key_still_present(&uk.key_file_path, &uk.vault_id_hex)
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    if usb_pulled {
                        if let Ok(mut guard) = st.lock() {
                            if guard.vault.is_some() {
                                guard.lock_and_zeroize();
                            }
                        }
                        WatchdogEvent::UsbPulled
                    } else if auto_lock_secs > 0
                        && last_activity.elapsed() >= Duration::from_secs(auto_lock_secs)
                    {
                        if let Ok(mut guard) = st.lock() {
                            if guard.vault.is_some() {
                                guard.lock_and_zeroize();
                            }
                        }
                        WatchdogEvent::AutoLocked
                    } else {
                        WatchdogEvent::None
                    }
                } else if let Some(vid) = cached_vault_id {
                    // Locked: hot-detect Aegis USB Hardware Key plug-in / removal!
                    let now_detected = scan_for_matching_usb_key(&vid).map(|(meta, _sk)| meta);
                    if now_detected == prev_detected_usb {
                        WatchdogEvent::None
                    } else {
                        let badge = now_detected.as_ref().map(detected_to_badge);
                        if let Ok(mut guard) = st.lock() {
                            guard.detected_usb_on_lock = now_detected;
                        }
                        WatchdogEvent::UsbStatusChanged(badge)
                    }
                } else {
                    WatchdogEvent::None
                };

                match event {
                    WatchdogEvent::None => {}
                    WatchdogEvent::AutoLocked => {
                        let _ = handle.emit("vault-auto-locked", ());
                    }
                    WatchdogEvent::UsbPulled => {
                        let _ = handle.emit("vault-usb-pulled", ());
                    }
                    WatchdogEvent::UsbStatusChanged(badge) => {
                        let _ = handle.emit("usb-key-status", badge);
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            touch_activity,
            evaluate_password,
            suggest_passphrase,
            create_vault,
            unlock_vault,
            lock_vault,
            list_entries,
            get_entry,
            get_totp,
            save_entry,
            toggle_favorite,
            delete_entry,
            copy_secret,
            clear_clipboard_now,
            generate_secret,
            run_audit,
            change_master_password,
            rotate_vault_key,
            export_encrypted_backup,
            import_csv_file,
            set_auto_lock_secs,
            list_usb_drives,
            provision_usb_key,
            restore_local_key_from_usb,
            create_portable_usb,
            set_privacy_shield,
            set_dead_mans_switch,
            configure_duress_vault,
            remove_duress_vault,
            activate_license,
            deactivate_license,
            recover_vault_with_code,
            import_encrypted_backup,
            get_emergency_kit,
            open_entry_url,
            run_breach_check,
            check_for_updates,
            install_verified_update,
            auto_type_entry,
            import_totp_qr,
            list_entry_attachments,
            add_entry_attachment,
            export_entry_attachment,
            delete_entry_attachment,
            generate_shamir_shares,
            combine_shamir_shares,
            set_panic_wipe_attempts,
            merge_external_vault,
        ])
        .build(tauri::generate_context!());

    if let Ok(app) = app {
        app.run(move |app_handle, event| {
            if let tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit = event {
                let ephem_dir = if let Ok(mut guard) = exit_state.lock() {
                    guard.lock_and_zeroize();
                    guard.ephemeral_webview_dir.clone()
                } else {
                    None
                };
                if let Some(dir) = ephem_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                let _ = app_handle.state::<AppHandleState>();
            }
        });
    }
}
