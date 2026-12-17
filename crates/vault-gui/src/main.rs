//! Aegis Vault Desktop — Hardened Tauri v2 Rust backend.
//!
//! All cryptography, OS memory locking, owner-only file persistence, brute-force throttling,
//! and Windows 11 private clipboard handling execute strictly in Rust (`vault-core` + `vault-os`).
//! `unsafe` code is strictly forbidden in this crate.

#![forbid(unsafe_code)]
#![deny(warnings)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager, State};
use vault_core::audit::DEFAULT_MAX_PASSWORD_AGE_DAYS;
use vault_core::model::current_unix_timestamp;
use vault_core::{
    audit_vault, generate_diceware_passphrase, generate_password, generate_totp_code, import_csv,
    load_secret_key_file, load_vault_file, save_secret_key_file, save_vault_atomic,
    validate_master_password, validate_totp_secret, BruteForceGuard, CsvImportFormat,
    GeneratorOptions, KdfParams, MasterPassword, SecretKey, UnlockedVault, VaultEntry, VaultError,
    DEFAULT_AUTO_LOCK_SECS, MIN_PASSWORD_LENGTH,
};
use vault_os::{
    disable_core_dumps, install_secure_panic_hook, ClipboardGuard, DEFAULT_CLIPBOARD_CLEAR_SECS,
};
use zeroize::Zeroizing;

struct SharedState {
    vault_path: PathBuf,
    key_path: PathBuf,
    vault: Option<UnlockedVault>,
    clipboard_guard: Option<ClipboardGuard>,
    last_activity: Instant,
    auto_lock_secs: u64,
    warnings: Vec<String>,
}

impl SharedState {
    fn new(vault_path: PathBuf, key_path: PathBuf, startup_warning: Option<String>) -> Self {
        let mut warnings = Vec::new();
        if let Some(w) = startup_warning {
            warnings.push(w);
        }
        Self {
            vault_path,
            key_path,
            vault: None,
            clipboard_guard: None,
            last_activity: Instant::now(),
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
            warnings,
        }
    }

    fn lock_and_zeroize(&mut self) {
        self.vault = None; // Immediately drops & zeroizes VaultKey and VaultPayload.
        if let Some(guard) = self.clipboard_guard.take() {
            let _ = guard.clear_now();
        }
    }

    fn persist(&mut self) -> Result<(), String> {
        let Some(ref mut v) = self.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        let sealed = v.seal().map_err(|e| e.to_string())?;
        save_vault_atomic(&self.vault_path, &sealed).map_err(|e| e.to_string())?;
        Ok(())
    }
}

type AppHandleState = Arc<Mutex<SharedState>>;

#[derive(Serialize)]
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

fn build_status(st: &SharedState) -> StatusDto {
    let remaining_lock_secs = if st.vault.is_some() && st.auto_lock_secs > 0 {
        st.auto_lock_secs
            .saturating_sub(st.last_activity.elapsed().as_secs())
    } else {
        0
    };

    let (entry_count, favorites_count, totp_count, key_generation, tags) =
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
            )
        } else {
            (0, 0, 0, 0, Vec::new())
        };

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

    let (unlocked, secret_key_text, recovery_code_text, kdf_summary) =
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
            Ok((
                unlocked,
                secret_key.to_formatted(),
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
        for w in unlocked.lock_warnings() {
            st.warnings.push(w.clone());
        }
        st.auto_lock_secs = unlocked.payload().metadata.auto_lock_secs;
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
    state: State<'_, AppHandleState>,
) -> Result<StatusDto, String> {
    let (vault_path, key_path) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        (st.vault_path.clone(), st.key_path.clone())
    };

    let mp = MasterPassword::new(master_password);
    let manual_sk = secret_key_manual.map(Zeroizing::new);

    let unlocked = tauri::async_runtime::spawn_blocking(move || -> Result<UnlockedVault, String> {
        let mut bf = BruteForceGuard::load_for_vault(&vault_path).map_err(|e| e.to_string())?;
        bf.check_allowed().map_err(|e| e.to_string())?;

        let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
        let secret_key = if key_path.exists() {
            load_secret_key_file(&key_path).map_err(|e| e.to_string())?
        } else {
            let raw = manual_sk
                .as_deref()
                .ok_or_else(|| "128-Bit Secret Key erforderlich (vault.key nicht gefunden)".to_owned())?;
            SecretKey::parse_formatted(raw).map_err(|e| e.to_string())?
        };

        match UnlockedVault::open(&vault_file, &mp, &secret_key) {
            Ok(v) => {
                let _ = bf.record_success();
                Ok(v)
            }
            Err(VaultError::AuthenticationFailed) => {
                let delay = bf.record_failure().unwrap_or(0);
                if delay > 0 {
                    Err(format!(
                        "Falsches Master-Passwort oder falscher Secret Key (Versuch {}). Nächster Versuch in {delay}s.",
                        bf.failed_attempts()
                    ))
                } else {
                    Err("Falsches Master-Passwort oder falscher Secret Key.".to_owned())
                }
            }
            Err(e) => Err(e.to_string()),
        }
    })
    .await
    .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    let mut st = state
        .lock()
        .map_err(|_| "Interner Sperrfehler".to_owned())?;
    for w in unlocked.lock_warnings() {
        if !st.warnings.contains(w) {
            st.warnings.push(w.clone());
        }
    }
    st.auto_lock_secs = unlocked.payload().metadata.auto_lock_secs;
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

    let totp_opt = input
        .totp_secret
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(ref sec) = totp_opt {
        validate_totp_secret(sec).map_err(|e| e.to_string())?;
    }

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
    {
        let Some(ref mut v) = st.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        let pos = v
            .payload()
            .entries
            .iter()
            .position(|e| e.id_hex() == id)
            .ok_or_else(|| "Eintrag nicht gefunden.".to_owned())?;
        let _ = v.payload_mut().entries.remove(pos);
        v.payload_mut().updated_at = current_unix_timestamp();
    }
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
    let (vault_path, key_path) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if st.vault.is_none() {
            return Err("Vault ist gesperrt.".to_owned());
        }
        (st.vault_path.clone(), st.key_path.clone())
    };

    let cur_mp = MasterPassword::new(current_password);
    let new_mp = MasterPassword::new(new_password);
    validate_master_password(&new_mp, &[]).map_err(|e| e.to_string())?;

    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
        let secret_key = load_secret_key_file(&key_path).map_err(|e| e.to_string())?;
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
    let (vault_path, key_path) = {
        let st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        if st.vault.is_none() {
            return Err("Vault ist gesperrt.".to_owned());
        }
        (st.vault_path.clone(), st.key_path.clone())
    };

    let mp = MasterPassword::new(master_password);

    let (reopened, key_generation, recovery_code) =
        tauri::async_runtime::spawn_blocking(move || -> Result<_, String> {
            let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
            let secret_key = load_secret_key_file(&key_path).map_err(|e| e.to_string())?;
            let mut unlocked =
                UnlockedVault::open(&vault_file, &mp, &secret_key).map_err(|e| e.to_string())?;
            let (rotated, maybe_rec) = unlocked
                .rotate_vault_key(&mp, &secret_key, new_recovery)
                .map_err(|e| e.to_string())?;
            let gen = rotated.header.key_generation;
            save_vault_atomic(&vault_path, &rotated).map_err(|e| e.to_string())?;
            Ok((unlocked, gen, maybe_rec.map(|r| r.to_formatted())))
        })
        .await
        .map_err(|_| "Hintergrundaufgabe abgebrochen".to_owned())??;

    {
        let mut st = state
            .lock()
            .map_err(|_| "Interner Sperrfehler".to_owned())?;
        st.vault = Some(reopened);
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
        let (payload, kdf_params) = payload_snapshot;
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

fn main() {
    install_secure_panic_hook();
    let startup_warning = disable_core_dumps()
        .err()
        .map(|e| format!("Sicherheitswarnung: {e}"));

    let vault_path = default_vault_path();
    let key_path = default_key_path(&vault_path);
    let shared: AppHandleState = Arc::new(Mutex::new(SharedState::new(
        vault_path,
        key_path,
        startup_warning,
    )));
    let watchdog_state = Arc::clone(&shared);
    let exit_state = Arc::clone(&shared);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(shared)
        .setup(move |app| {
            let handle = app.handle().clone();
            let st = Arc::clone(&watchdog_state);
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                let locked_now = {
                    let Ok(mut guard) = st.lock() else {
                        continue;
                    };
                    if guard.vault.is_some()
                        && guard.auto_lock_secs > 0
                        && guard.last_activity.elapsed() >= Duration::from_secs(guard.auto_lock_secs)
                    {
                        guard.lock_and_zeroize();
                        true
                    } else {
                        false
                    }
                };
                if locked_now {
                    let _ = handle.emit("vault-auto-locked", ());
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
        ])
        .build(tauri::generate_context!());

    if let Ok(app) = app {
        app.run(move |app_handle, event| {
            if let tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit = event {
                if let Ok(mut guard) = exit_state.lock() {
                    guard.lock_and_zeroize();
                }
                let _ = app_handle.state::<AppHandleState>();
            }
        });
    }
}
