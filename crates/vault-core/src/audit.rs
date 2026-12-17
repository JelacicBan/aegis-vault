use std::collections::HashMap;

use data_encoding::HEXUPPER;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::model::{current_unix_timestamp, VaultPayload};
use crate::secrets::fill_random;

/// Default age threshold (180 days) after which an unchanged password is flagged as old.
pub const DEFAULT_MAX_PASSWORD_AGE_DAYS: u64 = 180;

/// Entry flagged for having a weak password. Never embeds the plaintext password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeakEntryFinding {
    pub entry_id: String,
    pub title: String,
    pub score: u8,
    pub length: usize,
}

/// Group of entries sharing the exact same password. Never embeds the plaintext password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub titles: Vec<String>,
}

/// Entry flagged for an old password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldEntryFinding {
    pub entry_id: String,
    pub title: String,
    pub age_days: u64,
}

/// Aggregate security audit report for a vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub total_entries: usize,
    pub weak_entries: Vec<WeakEntryFinding>,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub old_entries: Vec<OldEntryFinding>,
}

impl AuditReport {
    pub fn has_issues(&self) -> bool {
        !self.weak_entries.is_empty()
            || !self.duplicate_groups.is_empty()
            || !self.old_entries.is_empty()
    }
}

/// Audits all entries in `payload` for weak, reused, and stale passwords.
///
/// Duplicate detection uses a per-invocation random-keyed SHA-256 hash so plaintext passwords
/// are never stored as hash-map keys.
pub fn audit_vault(
    payload: &VaultPayload,
    max_age_days: u64,
) -> Result<AuditReport, VaultError> {
    let now = current_unix_timestamp();
    let max_age_secs = i64::try_from(max_age_days.saturating_mul(86_400)).unwrap_or(i64::MAX);

    let mut ephemeral_key = Zeroizing::new([0u8; 32]);
    fill_random(ephemeral_key.as_mut())?;

    let mut weak_entries = Vec::new();
    let mut old_entries = Vec::new();
    let mut hash_groups: HashMap<[u8; 32], Vec<String>> = HashMap::new();

    for entry in &payload.entries {
        // 1. Strength check via zxcvbn + length.
        let mut inputs: Vec<&str> = Vec::with_capacity(3);
        if !entry.title.is_empty() {
            inputs.push(entry.title.as_str());
        }
        if !entry.username.is_empty() {
            inputs.push(entry.username.as_str());
        }
        if let Some(url) = &entry.url {
            if !url.is_empty() {
                inputs.push(url.as_str());
            }
        }
        let estimate = zxcvbn::zxcvbn(&entry.password, &inputs);
        let score = u8::from(estimate.score());
        let len = entry.password.chars().count();
        if score < 3 || len < 12 {
            weak_entries.push(WeakEntryFinding {
                entry_id: entry.short_id(),
                title: entry.title.clone(),
                score,
                length: len,
            });
        }

        // 2. Reused password grouping via ephemeral keyed SHA-256.
        let mut hasher = Sha256::new();
        hasher.update(ephemeral_key.as_slice());
        hasher.update(entry.password.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        hash_groups
            .entry(digest)
            .or_default()
            .push(entry.title.clone());

        // 3. Age check.
        let age_secs = now.saturating_sub(entry.updated_at);
        if age_secs > max_age_secs {
            let age_days = u64::try_from(age_secs / 86_400).unwrap_or(0);
            old_entries.push(OldEntryFinding {
                entry_id: entry.short_id(),
                title: entry.title.clone(),
                age_days,
            });
        }
    }

    let mut duplicate_groups: Vec<DuplicateGroup> = hash_groups
        .into_values()
        .filter(|titles| titles.len() > 1)
        .map(|mut titles| {
            titles.sort();
            DuplicateGroup { titles }
        })
        .collect();
    duplicate_groups.sort_by(|a, b| a.titles.cmp(&b.titles));

    Ok(AuditReport {
        total_entries: payload.entries.len(),
        weak_entries,
        duplicate_groups,
        old_entries,
    })
}

/// Computes the uppercase SHA-1 hex digest of `password` split into `(5-char prefix, 35-char suffix)`
/// for Have I Been Pwned k-Anonymity queries.
///
/// NOTE: SHA-1 is used ONLY here as mandated by the HIBP k-Anonymity API protocol.
pub fn hibp_sha1_prefix_suffix(password: &str) -> (String, Zeroizing<String>) {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let hex = Zeroizing::new(HEXUPPER.encode(&digest));
    let prefix = hex[..5].to_owned();
    let suffix = Zeroizing::new(hex[5..].to_owned());
    (prefix, suffix)
}
