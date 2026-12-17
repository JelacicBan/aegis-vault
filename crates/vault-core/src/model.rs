use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::VaultError;
use crate::secrets::fill_random;

/// Default auto-lock inactivity timeout (2 minutes).
pub const DEFAULT_AUTO_LOCK_SECS: u64 = 120;
/// Maximum number of entries allowed inside a single vault (anti-DoS guard).
pub const MAX_ENTRIES: usize = 100_000;
/// Maximum password history entries retained per vault entry.
pub const MAX_HISTORY_PER_ENTRY: usize = 100;

/// Returns the current Unix timestamp in seconds (UTC).
pub fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Historical password retained inside an entry when its password is updated.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at: i64,
}

impl fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryEntry")
            .field("password", &"[REDACTED]")
            .field("changed_at", &self.changed_at)
            .finish()
    }
}

/// A single credential entry stored encrypted inside the vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    pub id: [u8; 16],
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub tags: Vec<String>,
    pub totp_secret: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub favorite: bool,
    pub history: Vec<PasswordHistoryEntry>,
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEntry")
            .field("id", &self.id_hex())
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("url", &self.url)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("tags", &self.tags)
            .field("totp_secret", &self.totp_secret.as_ref().map(|_| "[REDACTED]"))
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("favorite", &self.favorite)
            .field("history_len", &self.history.len())
            .finish()
    }
}

impl VaultEntry {
    /// Creates a new vault entry with a random 128-bit ID and current timestamps.
    pub fn new(title: String, username: String, password: String) -> Result<Self, VaultError> {
        let mut id = [0u8; 16];
        fill_random(&mut id)?;
        let now = current_unix_timestamp();
        Ok(Self {
            id,
            title,
            username,
            password,
            url: None,
            notes: None,
            tags: Vec::new(),
            totp_secret: None,
            created_at: now,
            updated_at: now,
            favorite: false,
            history: Vec::new(),
        })
    }

    /// Lowercase hex encoding of the 128-bit entry identifier.
    pub fn id_hex(&self) -> String {
        HEXLOWER.encode(&self.id)
    }

    /// Short 8-character prefix of the entry ID for display.
    pub fn short_id(&self) -> String {
        HEXLOWER.encode(&self.id[..4])
    }

    /// Updates the entry password, preserving the previous password in `history`.
    pub fn set_password(&mut self, new_password: String) {
        let now = current_unix_timestamp();
        if self.password != new_password {
            let old = std::mem::replace(&mut self.password, new_password);
            if !old.is_empty() {
                self.history.push(PasswordHistoryEntry {
                    password: old,
                    changed_at: now,
                });
                if self.history.len() > MAX_HISTORY_PER_ENTRY {
                    let excess = self.history.len() - MAX_HISTORY_PER_ENTRY;
                    self.history.drain(..excess);
                }
            }
            self.updated_at = now;
        }
    }

    /// Returns whether the entry matches a case-insensitive search query and optional filters.
    pub fn matches(&self, query: &str, tag_filter: Option<&str>, favorites_only: bool) -> bool {
        if favorites_only && !self.favorite {
            return false;
        }
        if let Some(tag) = tag_filter {
            let tag_lc = tag.to_lowercase();
            if !self.tags.iter().any(|t| t.to_lowercase() == tag_lc) {
                return false;
            }
        }
        if query.is_empty() {
            return true;
        }
        let q = query.to_lowercase();
        self.title.to_lowercase().contains(&q)
            || self.username.to_lowercase().contains(&q)
            || self
                .url
                .as_ref()
                .is_some_and(|u| u.to_lowercase().contains(&q))
            || self.tags.iter().any(|t| t.to_lowercase().contains(&q))
    }
}

/// Legacy `VaultFormat v1` metadata (2 fields, preserved for lossless backward-compatible reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct VaultMetadataV1 {
    pub breach_check_consent: bool,
    pub auto_lock_secs: u64,
}

/// Legacy `VaultFormat v1` payload structure.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct VaultPayloadV1 {
    pub created_at: i64,
    pub updated_at: i64,
    pub metadata: VaultMetadataV1,
    pub entries: Vec<VaultEntry>,
}

impl VaultPayloadV1 {
    pub(crate) fn from_payload(p: &VaultPayload) -> Self {
        Self {
            created_at: p.created_at,
            updated_at: p.updated_at,
            metadata: VaultMetadataV1 {
                breach_check_consent: p.metadata.breach_check_consent,
                auto_lock_secs: p.metadata.auto_lock_secs,
            },
            entries: p.entries.clone(),
        }
    }
}

impl From<VaultPayloadV1> for VaultPayload {
    fn from(mut v1: VaultPayloadV1) -> Self {
        Self {
            created_at: v1.created_at,
            updated_at: v1.updated_at,
            metadata: VaultMetadata {
                breach_check_consent: v1.metadata.breach_check_consent,
                auto_lock_secs: v1.metadata.auto_lock_secs,
                privacy_shield: true,
                dead_mans_switch: true,
                duress_configured: false,
            },
            entries: std::mem::take(&mut v1.entries),
        }
    }
}

/// Non-secret vault preferences stored encrypted inside the payload (`VaultFormat v2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[allow(clippy::struct_excessive_bools)]
pub struct VaultMetadata {
    /// Explicit user consent for optional online HIBP k-Anonymity breach checks (default: false).
    pub breach_check_consent: bool,
    /// Inactivity auto-lock duration in seconds (default: 120).
    pub auto_lock_secs: u64,
    /// Windows/macOS anti-screenshot capture protection (`WDA_EXCLUDEFROMCAPTURE`, default: true).
    pub privacy_shield: bool,
    /// Instant lock & RAM zeroize when active USB key or portable stick is unplugged (default: true).
    pub dead_mans_switch: bool,
    /// Encrypted flag indicating whether a secondary Duress (Tarn-Tresor) slot is active.
    /// Always `false` inside the Duress payload itself and NEVER stored in the unencrypted header.
    pub duress_configured: bool,
}

impl Default for VaultMetadata {
    fn default() -> Self {
        Self {
            breach_check_consent: false,
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
            privacy_shield: true,
            dead_mans_switch: true,
            duress_configured: false,
        }
    }
}

/// Encrypted vault payload containing metadata and all entries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultPayload {
    pub created_at: i64,
    pub updated_at: i64,
    pub metadata: VaultMetadata,
    pub entries: Vec<VaultEntry>,
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("metadata", &self.metadata)
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl VaultPayload {
    /// Creates an empty vault payload with default settings.
    pub fn new() -> Self {
        let now = current_unix_timestamp();
        Self {
            created_at: now,
            updated_at: now,
            metadata: VaultMetadata::default(),
            entries: Vec::new(),
        }
    }

    /// Validates payload constraints after deserialization.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(VaultError::SizeLimitExceeded(format!(
                "entry count {} exceeds limit {MAX_ENTRIES}",
                self.entries.len()
            )));
        }
        Ok(())
    }

    /// Adds an entry to the vault and updates the vault timestamp.
    pub fn add_entry(&mut self, entry: VaultEntry) -> Result<(), VaultError> {
        if self.entries.len() >= MAX_ENTRIES {
            return Err(VaultError::SizeLimitExceeded(format!(
                "maximum entry count ({MAX_ENTRIES}) reached"
            )));
        }
        self.entries.push(entry);
        self.updated_at = current_unix_timestamp();
        Ok(())
    }

    /// Finds an entry by exact ID hex, ID prefix (minimum 6 hex chars), or case-insensitive title.
    pub fn find_entry(&self, selector: &str) -> Option<&VaultEntry> {
        let sel_lc = selector.trim().to_lowercase();
        if sel_lc.is_empty() {
            return None;
        }
        // 1. Exact title match (case-insensitive)
        if let Some(e) = self.entries.iter().find(|e| e.title.to_lowercase() == sel_lc) {
            return Some(e);
        }
        // 2. Full or prefix ID match
        if sel_lc.len() >= 6 {
            if let Some(e) = self.entries.iter().find(|e| e.id_hex().starts_with(&sel_lc)) {
                return Some(e);
            }
        }
        None
    }

    /// Mutable lookup matching `find_entry`.
    pub fn find_entry_mut(&mut self, selector: &str) -> Option<&mut VaultEntry> {
        let sel_lc = selector.trim().to_lowercase();
        if sel_lc.is_empty() {
            return None;
        }
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.title.to_lowercase() == sel_lc)
        {
            return self.entries.get_mut(pos);
        }
        if sel_lc.len() >= 6 {
            if let Some(pos) = self
                .entries
                .iter()
                .position(|e| e.id_hex().starts_with(&sel_lc))
            {
                return self.entries.get_mut(pos);
            }
        }
        None
    }

    /// Removes an entry by selector and returns whether an entry was deleted.
    pub fn delete_entry(&mut self, selector: &str) -> Result<(), VaultError> {
        let sel_lc = selector.trim().to_lowercase();
        let pos = self
            .entries
            .iter()
            .position(|e| {
                e.title.to_lowercase() == sel_lc
                    || (sel_lc.len() >= 6 && e.id_hex().starts_with(&sel_lc))
            })
            .ok_or(VaultError::EntryNotFound)?;
        let _removed = self.entries.remove(pos);
        self.updated_at = current_unix_timestamp();
        Ok(())
    }

    /// Searches and filters entries.
    pub fn search(
        &self,
        query: &str,
        tag_filter: Option<&str>,
        favorites_only: bool,
    ) -> Vec<&VaultEntry> {
        self.entries
            .iter()
            .filter(|e| e.matches(query, tag_filter, favorites_only))
            .collect()
    }
}

impl Default for VaultPayload {
    fn default() -> Self {
        Self::new()
    }
}
