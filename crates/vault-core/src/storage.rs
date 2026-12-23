use std::io::Write;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::format::{VaultFile, MAX_VAULT_FILE_BYTES};
use crate::model::current_unix_timestamp;
use crate::secrets::{fill_random, SecretKey};

/// Maximum backoff delay for persistent brute-force throttling (5 minutes).
const MAX_BACKOFF_SECS: u64 = 300;

/// Saves `vault_file` atomically with owner-only permissions and automatic backup of the
/// previous version (`<vault>.bak`).
///
/// Protocol:
/// 1. Write serialized bytes into a newly created random temp file in the SAME directory
///    (`create_new(true)` + owner-only permissions).
/// 2. `fsync` (`sync_all`) the temp file.
/// 3. If `path` already exists, copy its previous contents atomically to `<path>.bak` with
///    owner-only permissions + `fsync`.
/// 4. Atomically replace `path` with the temp file (`MoveFileExW` write-through / `rename` + dir fsync).
pub fn save_vault_atomic(path: &Path, vault_file: &VaultFile) -> Result<(), VaultError> {
    let bytes = vault_file.to_bytes()?;
    write_atomic_with_backup(path, &bytes, true)
}

/// Low-level crash-safe atomic write helper (exposed for deterministic interruption tests).
pub fn write_atomic_with_backup(
    path: &Path,
    bytes: &[u8],
    create_backup: bool,
) -> Result<(), VaultError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let temp_path = random_sibling_path(path, "tmp")?;
    let write_res = (|| -> Result<(), VaultError> {
        let mut f = vault_os::create_private_file(&temp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }

    if create_backup && path.exists() {
        let meta = std::fs::metadata(path)?;
        let max_u64 = u64::try_from(MAX_VAULT_FILE_BYTES).unwrap_or(u64::MAX);
        if meta.len() > max_u64 {
            let _ = std::fs::remove_file(&temp_path);
            return Err(VaultError::SizeLimitExceeded(
                "existing vault file exceeds maximum allowed size".to_owned(),
            ));
        }
        let existing = std::fs::read(path)?;
        let bak_path = backup_path_for(path);
        let bak_tmp = random_sibling_path(&bak_path, "tmp")?;
        let bak_res = (|| -> Result<(), VaultError> {
            let mut bf = vault_os::create_private_file(&bak_tmp)?;
            bf.write_all(&existing)?;
            bf.sync_all()?;
            Ok(())
        })();
        match bak_res {
            Ok(()) => {
                if let Err(err) = vault_os::atomic_replace(&bak_tmp, &bak_path) {
                    let _ = std::fs::remove_file(&bak_tmp);
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(VaultError::Os(err));
                }
            }
            Err(err) => {
                let _ = std::fs::remove_file(&bak_tmp);
                let _ = std::fs::remove_file(&temp_path);
                return Err(err);
            }
        }
    }

    if let Err(err) = vault_os::atomic_replace(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(VaultError::Os(err));
    }
    vault_os::set_owner_only_permissions(path)?;
    Ok(())
}

/// Returns the automatic backup path (`<vault>.bak`) for `vault_path`.
pub fn backup_path_for(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

/// Returns the persistent brute-force lockstate path (`<vault>.lockstate`).
pub fn lockstate_path_for(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_os_string();
    os.push(".lockstate");
    PathBuf::from(os)
}

fn random_sibling_path(target: &Path, ext: &str) -> Result<PathBuf, VaultError> {
    let mut rand_bytes = [0u8; 8];
    fill_random(&mut rand_bytes)?;
    let suffix = HEXLOWER.encode(&rand_bytes);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!(".{file_name}.{suffix}.{ext}")))
}

/// Loads and parses a `VaultFile` from disk, enforcing file-size limits prior to reading.
pub fn load_vault_file(path: &Path) -> Result<VaultFile, VaultError> {
    let meta = std::fs::metadata(path)?;
    let max_u64 = u64::try_from(MAX_VAULT_FILE_BYTES).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(VaultError::SizeLimitExceeded(
            "vault file exceeds maximum allowed size".to_owned(),
        ));
    }
    let bytes = std::fs::read(path)?;
    VaultFile::from_bytes(&bytes)
}

/// Saves the formatted 128-bit `SecretKey` to a separate owner-only file atomically.
pub fn save_secret_key_file(path: &Path, key: &SecretKey) -> Result<(), VaultError> {
    let formatted = key.to_formatted();
    let content = Zeroizing::new(format!("{}\n", formatted.as_str()));
    write_atomic_with_backup(path, content.as_bytes(), false)
}

/// Loads a formatted 128-bit `SecretKey` from a separate key file.
pub fn load_secret_key_file(path: &Path) -> Result<SecretKey, VaultError> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > 1024 {
        return Err(VaultError::InvalidSecretKey);
    }
    let content = Zeroizing::new(std::fs::read_to_string(path)?);
    SecretKey::parse_formatted(&content)
}

/// Persistent exponential-backoff brute-force throttle state stored alongside a vault.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LockStateData {
    failed_attempts: u32,
    locked_until_unix: i64,
}

/// Persistent brute-force protection guard.
pub struct BruteForceGuard {
    state_path: PathBuf,
    data: LockStateData,
}

impl BruteForceGuard {
    /// Loads existing throttle state for `vault_path`, or initializes a clean state if absent.
    pub fn load_for_vault(vault_path: &Path) -> Result<Self, VaultError> {
        let state_path = lockstate_path_for(vault_path);
        let data = if state_path.exists() {
            let meta = std::fs::metadata(&state_path)?;
            if meta.len() > 1024 {
                LockStateData::default()
            } else {
                let bytes = std::fs::read(&state_path)?;
                postcard::from_bytes(&bytes).unwrap_or_default()
            }
        } else {
            LockStateData::default()
        };
        Ok(Self { state_path, data })
    }

    /// Checks whether an unlock attempt is currently permitted.
    pub fn check_allowed(&self) -> Result<(), VaultError> {
        self.check_allowed_at(current_unix_timestamp())
    }

    /// Deterministic timestamp check (useful for unit tests).
    pub fn check_allowed_at(&self, now_unix: i64) -> Result<(), VaultError> {
        if now_unix < self.data.locked_until_unix {
            let wait_secs =
                u64::try_from(self.data.locked_until_unix.saturating_sub(now_unix)).unwrap_or(1);
            return Err(VaultError::RateLimited { wait_secs });
        }
        Ok(())
    }

    /// Records a failed unlock attempt and persists exponential backoff delay.
    pub fn record_failure(&mut self) -> Result<u64, VaultError> {
        self.record_failure_at(current_unix_timestamp())
    }

    /// Deterministic failure recorder.
    pub fn record_failure_at(&mut self, now_unix: i64) -> Result<u64, VaultError> {
        self.data.failed_attempts = self.data.failed_attempts.saturating_add(1);
        let delay = backoff_seconds(self.data.failed_attempts);
        self.data.locked_until_unix =
            now_unix.saturating_add(i64::try_from(delay).unwrap_or(i64::MAX));
        self.persist()?;
        Ok(delay)
    }

    /// Resets the throttle state upon successful authentication.
    pub fn record_success(&mut self) -> Result<(), VaultError> {
        if self.data.failed_attempts > 0 || self.data.locked_until_unix > 0 {
            self.data = LockStateData::default();
            self.persist()?;
        }
        Ok(())
    }

    /// Returns the number of consecutive failed unlock attempts.
    pub fn failed_attempts(&self) -> u32 {
        self.data.failed_attempts
    }

    fn persist(&self) -> Result<(), VaultError> {
        let bytes =
            postcard::to_allocvec(&self.data).map_err(|_| VaultError::SerializationFailed)?;
        write_atomic_with_backup(&self.state_path, &bytes, false)
    }
}

/// Computes exponential backoff seconds: 0s for attempts 1–2, then 2^(n-2) capped at 300s.
pub fn backoff_seconds(failed_attempts: u32) -> u64 {
    if failed_attempts <= 2 {
        return 0;
    }
    let exp = (failed_attempts - 2).min(9);
    let raw = 1u64.checked_shl(exp).unwrap_or(MAX_BACKOFF_SECS);
    raw.min(MAX_BACKOFF_SECS)
}

/// Returns the panic-erase policy file path next to `vault_path`.
pub fn panic_policy_path_for(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("panic-policy.cfg")
}

/// Loads the opt-in Panic-Erase threshold (`0` = disabled; otherwise consecutive failed unlock
/// attempts before local `vault.key` is shredded via `secure_delete_file`).
pub fn load_panic_wipe_attempts(vault_path: &Path) -> u32 {
    let path = panic_policy_path_for(vault_path);
    let Ok(raw) = std::fs::read_to_string(path) else {
        return 0;
    };
    let parsed = raw.trim().parse::<u32>().unwrap_or(0);
    if parsed == 0 || (3..=50).contains(&parsed) {
        parsed
    } else {
        0
    }
}

/// Persists the opt-in Panic-Erase threshold (`0` = disabled, or `3..=50`).
pub fn save_panic_wipe_attempts(vault_path: &Path, attempts: u32) -> Result<(), VaultError> {
    if attempts != 0 && !(3..=50).contains(&attempts) {
        return Err(VaultError::InvalidFormat(
            "panic wipe threshold must be 0 (disabled) or between 3 and 50".to_owned(),
        ));
    }
    let path = panic_policy_path_for(vault_path);
    if attempts == 0 {
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        return Ok(());
    }
    write_atomic_with_backup(&path, format!("{attempts}\n").as_bytes(), false)
}

