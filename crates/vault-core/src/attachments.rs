//! Encrypted Document Safe (`safe/<doc_id>.aegisdoc`) — zero-filename-leakage attachments.
//!
//! Each attachment is encrypted independently with XChaCha20-Poly1305 using a domain-separated
//! 256-bit subkey derived via HKDF-SHA256 from the Vault Key (`info = "AEGIS-DOCSAFE-V1" || doc_id`).
//! On disk, only random 16-byte hex IDs are visible; original filename, MIME hint, entry binding,
//! and binary content are encrypted and authenticated with the header as Associated Data (AAD).

use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use vault_os::secure_delete_file;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{aead_decrypt, aead_encrypt};
use crate::error::VaultError;
use crate::model::current_unix_timestamp;
use crate::secrets::{fill_random, VaultKey};
use crate::storage::write_atomic_with_backup;

const NONCE_LEN: usize = 24;
const DOC_MAGIC: [u8; 8] = *b"AGDOC001";
const DOC_KDF_INFO_PREFIX: &[u8] = b"AEGIS-DOCSAFE-V1";
const SAFE_DIR_NAME: &str = "safe";
/// Hard per-attachment size cap (15 MiB) to prevent memory exhaustion / `DoS`.
pub const MAX_ATTACHMENT_BYTES: usize = 15 * 1024 * 1024;
const HEADER_LEN: usize = 8 + 16 + NONCE_LEN; // magic (8) + doc_id (16) + nonce (24) = 48

/// Summary metadata of an encrypted attachment (returned to UI without loading file content).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub doc_id: String,
    pub entry_id: String,
    pub filename: String,
    pub size_bytes: usize,
    pub added_at: i64,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct EncryptedDocPayload {
    entry_id: [u8; 16],
    filename: String,
    added_at: i64,
    content: Vec<u8>,
}

/// Returns the `<vault_dir>/safe` directory path for a vault.
pub fn safe_dir_for_vault(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(SAFE_DIR_NAME)
}

fn ensure_private_safe_dir(safe_dir: &Path) -> Result<(), VaultError> {
    fs::create_dir_all(safe_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(safe_dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn derive_doc_key(vault_key: &VaultKey, doc_id: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let hk = Hkdf::<Sha256>::new(Some(doc_id), vault_key.as_bytes());
    let mut info = Vec::with_capacity(DOC_KDF_INFO_PREFIX.len() + 16);
    info.extend_from_slice(DOC_KDF_INFO_PREFIX);
    info.extend_from_slice(doc_id);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut key[..])
        .map_err(|_| VaultError::KdfFailed)?;
    Ok(key)
}

/// Strips directory components and unsafe control characters from an attachment filename.
pub fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("document.bin");
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .take(120)
        .collect();
    if clean.trim().is_empty() {
        "document.bin".to_owned()
    } else {
        clean.trim().to_owned()
    }
}

fn seal_doc_blob(
    vault_key: &VaultKey,
    doc_id: &[u8; 16],
    payload: &EncryptedDocPayload,
) -> Result<Vec<u8>, VaultError> {
    let subkey = derive_doc_key(vault_key, doc_id)?;
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;

    let mut header = [0u8; HEADER_LEN];
    header[..8].copy_from_slice(&DOC_MAGIC);
    header[8..24].copy_from_slice(doc_id);
    header[24..HEADER_LEN].copy_from_slice(&nonce);

    let pt = Zeroizing::new(
        postcard::to_allocvec(payload).map_err(|_| VaultError::SerializationFailed)?,
    );
    let ct = aead_encrypt(&subkey, &nonce, &pt, &header)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_doc_blob(
    vault_key: &VaultKey,
    raw: &[u8],
) -> Result<([u8; 16], EncryptedDocPayload), VaultError> {
    if raw.len() < HEADER_LEN + 16 || raw.len() > HEADER_LEN + MAX_ATTACHMENT_BYTES + 4096 {
        return Err(VaultError::InvalidFormat(
            "invalid encrypted attachment file size".to_owned(),
        ));
    }
    if raw[..8] != DOC_MAGIC {
        return Err(VaultError::InvalidFormat(
            "invalid encrypted attachment magic".to_owned(),
        ));
    }
    let mut doc_id = [0u8; 16];
    doc_id.copy_from_slice(&raw[8..24]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&raw[24..HEADER_LEN]);

    let subkey = derive_doc_key(vault_key, &doc_id)?;
    let pt = aead_decrypt(&subkey, &nonce, &raw[HEADER_LEN..], &raw[..HEADER_LEN])?;
    let payload: EncryptedDocPayload =
        postcard::from_bytes(&pt).map_err(|_| VaultError::DeserializationFailed)?;
    Ok((doc_id, payload))
}

/// Encrypts and stores a file in `<vault_dir>/safe/<doc_id>.aegisdoc`.
pub fn save_encrypted_attachment(
    vault_path: &Path,
    vault_key: &VaultKey,
    entry_id: [u8; 16],
    original_filename: &str,
    data: &[u8],
) -> Result<AttachmentMeta, VaultError> {
    if data.is_empty() {
        return Err(VaultError::InvalidFormat(
            "cannot attach an empty file".to_owned(),
        ));
    }
    if data.len() > MAX_ATTACHMENT_BYTES {
        return Err(VaultError::SizeLimitExceeded(format!(
            "attachment exceeds maximum allowed size of {} MiB",
            MAX_ATTACHMENT_BYTES / (1024 * 1024)
        )));
    }

    let mut doc_id = [0u8; 16];
    fill_random(&mut doc_id)?;
    let filename = sanitize_filename(original_filename);
    let added_at = current_unix_timestamp();

    let payload = EncryptedDocPayload {
        entry_id,
        filename: filename.clone(),
        added_at,
        content: data.to_vec(),
    };
    let blob = seal_doc_blob(vault_key, &doc_id, &payload)?;
    drop(payload); // Deterministically zeroizes plaintext content + filename via ZeroizeOnDrop.

    let safe_dir = safe_dir_for_vault(vault_path);
    ensure_private_safe_dir(&safe_dir)?;
    let doc_id_hex = HEXLOWER.encode(&doc_id);
    let dest = safe_dir.join(format!("{doc_id_hex}.aegisdoc"));
    write_atomic_with_backup(&dest, &blob, false)?;

    Ok(AttachmentMeta {
        doc_id: doc_id_hex,
        entry_id: HEXLOWER.encode(&entry_id),
        filename,
        size_bytes: data.len(),
        added_at,
    })
}

/// Lists all encrypted attachments across all entries belonging to `vault_key`
/// (silently ignores attachments encrypted under another slot, preserving Duress stealth).
pub fn list_all_attachments(
    vault_path: &Path,
    vault_key: &VaultKey,
) -> Result<Vec<AttachmentMeta>, VaultError> {
    let safe_dir = safe_dir_for_vault(vault_path);
    if !safe_dir.is_dir() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    for entry in fs::read_dir(&safe_dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("aegisdoc") {
            continue;
        }
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok((doc_id, payload)) = open_doc_blob(vault_key, &raw) else {
            continue;
        };
        items.push(AttachmentMeta {
            doc_id: HEXLOWER.encode(&doc_id),
            entry_id: HEXLOWER.encode(&payload.entry_id),
            filename: payload.filename.clone(),
            size_bytes: payload.content.len(),
            added_at: payload.added_at,
        });
        // `payload` drops here and automatically zeroizes `content` + `filename`.
    }
    items.sort_by_key(|a| a.added_at);
    Ok(items)
}

/// Lists all encrypted attachments belonging to `entry_id` (ignores unreadable/other-slot docs).
pub fn list_attachments_for_entry(
    vault_path: &Path,
    vault_key: &VaultKey,
    entry_id: [u8; 16],
) -> Result<Vec<AttachmentMeta>, VaultError> {
    let target_hex = HEXLOWER.encode(&entry_id);
    let all = list_all_attachments(vault_path, vault_key)?;
    Ok(all.into_iter().filter(|m| m.entry_id == target_hex).collect())
}

/// Decrypts a single attachment by `doc_id_hex` and returns `(sanitized_filename, Zeroizing<Vec<u8>>)`.
pub fn read_encrypted_attachment(
    vault_path: &Path,
    vault_key: &VaultKey,
    doc_id_hex: &str,
) -> Result<(String, Zeroizing<Vec<u8>>), VaultError> {
    let clean_id = doc_id_hex.trim().to_ascii_lowercase();
    if clean_id.len() != 32 || !clean_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VaultError::InvalidFormat("invalid attachment ID".to_owned()));
    }
    let path = safe_dir_for_vault(vault_path).join(format!("{clean_id}.aegisdoc"));
    let raw = fs::read(&path)?;
    let (_id, mut payload) = open_doc_blob(vault_key, &raw)?;
    let filename = std::mem::take(&mut payload.filename);
    let content = Zeroizing::new(std::mem::take(&mut payload.content));
    Ok((filename, content))
}

/// Securely shreds and deletes an encrypted attachment by `doc_id_hex`.
pub fn delete_encrypted_attachment(vault_path: &Path, doc_id_hex: &str) -> Result<(), VaultError> {
    let clean_id = doc_id_hex.trim().to_ascii_lowercase();
    if clean_id.len() != 32 || !clean_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VaultError::InvalidFormat("invalid attachment ID".to_owned()));
    }
    let path = safe_dir_for_vault(vault_path).join(format!("{clean_id}.aegisdoc"));
    if path.exists() {
        secure_delete_file(&path)?;
    }
    Ok(())
}

/// Copies only those encrypted `.aegisdoc` files that authenticate under `vault_key`
/// from `src_vault_path`'s `safe/` directory into `dst_vault_path`'s `safe/` directory.
///
/// Stealth invariant: In Duress Mode, attachments encrypted under the Primary `VaultKey`
/// fail AEAD authentication and are NEVER copied to the Portable USB drive.
pub fn copy_matching_attachments(
    src_vault_path: &Path,
    dst_vault_path: &Path,
    vault_key: &VaultKey,
) -> Result<usize, VaultError> {
    let src_dir = safe_dir_for_vault(src_vault_path);
    if !src_dir.is_dir() {
        return Ok(0);
    }
    let dst_dir = safe_dir_for_vault(dst_vault_path);
    let mut copied = 0usize;
    for entry in fs::read_dir(&src_dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("aegisdoc") {
            continue;
        }
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok((doc_id, _payload)) = open_doc_blob(vault_key, &raw) else {
            continue;
        };
        if copied == 0 {
            ensure_private_safe_dir(&dst_dir)?;
        }
        let dest = dst_dir.join(format!("{}.aegisdoc", HEXLOWER.encode(&doc_id)));
        write_atomic_with_backup(&dest, &raw, false)?;
        copied += 1;
    }
    Ok(copied)
}

/// Re-encrypts all `.aegisdoc` files belonging to `old_key` under `new_key` during Vault Key rotation.
pub fn reencrypt_all_attachments(
    vault_path: &Path,
    old_key: &VaultKey,
    new_key: &VaultKey,
) -> Result<usize, VaultError> {
    let safe_dir = safe_dir_for_vault(vault_path);
    if !safe_dir.is_dir() {
        return Ok(0);
    }
    let mut rotated = 0usize;
    for entry in fs::read_dir(&safe_dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("aegisdoc") {
            continue;
        }
        let Ok(raw) = fs::read(&path) else { continue };
        let Ok((doc_id, payload)) = open_doc_blob(old_key, &raw) else {
            continue;
        };
        let resealed = seal_doc_blob(new_key, &doc_id, &payload)?;
        drop(payload);
        write_atomic_with_backup(&path, &resealed, false)?;
        rotated += 1;
    }
    Ok(rotated)
}
