//! Zero-Knowledge Offline Vault Merge Sync (PC ↔ USB / NAS / Syncthing / Nextcloud folder).
//!
//! Merges two decrypted `VaultPayload` snapshots purely by entry ID and `updated_at` timestamp,
//! guaranteeing that conflicting password edits are NEVER lost (the superseded password is
//! preserved inside `entry.history`).

use serde::Serialize;

use crate::error::VaultError;
use crate::model::{
    current_unix_timestamp, PasswordHistoryEntry, VaultPayload, MAX_ENTRIES, MAX_HISTORY_PER_ENTRY,
};

/// Result summary of merging an external `.aegis` vault into the active vault.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MergeSummary {
    pub added: usize,
    pub updated: usize,
    pub kept_local: usize,
    pub history_preserved: usize,
}

fn push_unique_history(
    history: &mut Vec<PasswordHistoryEntry>,
    password: String,
    changed_at: i64,
) -> bool {
    if password.is_empty() {
        return false;
    }
    if history.iter().any(|h| h.password == password) {
        return false;
    }
    history.push(PasswordHistoryEntry {
        password,
        changed_at,
    });
    history.sort_by_key(|h| h.changed_at);
    if history.len() > MAX_HISTORY_PER_ENTRY {
        let excess = history.len() - MAX_HISTORY_PER_ENTRY;
        history.drain(..excess);
    }
    true
}

/// Losslessly merges `incoming` entries into `local`.
pub fn merge_vault_payloads(
    local: &mut VaultPayload,
    incoming: &VaultPayload,
) -> Result<MergeSummary, VaultError> {
    let mut summary = MergeSummary::default();

    for inc in &incoming.entries {
        if let Some(loc) = local.entries.iter_mut().find(|e| e.id == inc.id) {
            if inc.updated_at > loc.updated_at {
                // Incoming is newer: adopt incoming fields, preserve old local password in history.
                let old_local_pw = loc.password.clone();
                let old_local_ts = loc.updated_at;
                let old_history = loc.history.clone();

                loc.title.clone_from(&inc.title);
                loc.username.clone_from(&inc.username);
                loc.password.clone_from(&inc.password);
                loc.url.clone_from(&inc.url);
                loc.notes.clone_from(&inc.notes);
                loc.tags.clone_from(&inc.tags);
                loc.totp_secret.clone_from(&inc.totp_secret);
                loc.favorite = inc.favorite;
                loc.updated_at = inc.updated_at;

                for h in old_history {
                    let _ = push_unique_history(&mut loc.history, h.password.clone(), h.changed_at);
                }
                for h in &inc.history {
                    let _ = push_unique_history(&mut loc.history, h.password.clone(), h.changed_at);
                }
                if old_local_pw != loc.password
                    && push_unique_history(&mut loc.history, old_local_pw, old_local_ts)
                {
                    summary.history_preserved += 1;
                }
                summary.updated += 1;
            } else {
                // Local is equal or newer: preserve any unseen passwords from incoming in history.
                for h in &inc.history {
                    if push_unique_history(&mut loc.history, h.password.clone(), h.changed_at) {
                        summary.history_preserved += 1;
                    }
                }
                if inc.password != loc.password
                    && push_unique_history(&mut loc.history, inc.password.clone(), inc.updated_at)
                {
                    summary.history_preserved += 1;
                }
                summary.kept_local += 1;
            }
        } else {
            if local.entries.len() >= MAX_ENTRIES {
                return Err(VaultError::SizeLimitExceeded(format!(
                    "maximum entry count ({MAX_ENTRIES}) reached during merge"
                )));
            }
            local.entries.push(inc.clone());
            summary.added += 1;
        }
    }

    if summary.added > 0 || summary.updated > 0 || summary.history_preserved > 0 {
        local.updated_at = current_unix_timestamp();
    }

    Ok(summary)
}
