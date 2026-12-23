//! Strictly opt-in Have I Been Pwned (HIBP) k-Anonymity breach checker for `vault-gui`.
//!
//! Only invoked on explicit user button click inside the Audit Dashboard.
//! Only the first 5 uppercase hex chars of each password's SHA-1 digest ever leave the device,
//! over TLS (`rustls` + `ring`) with `Add-Padding: true`. `WebView` CSP remains `connect-src 'none'`.

use std::collections::HashMap;
use std::time::Duration;

use serde::Serialize;
use vault_core::{ct_eq_bytes, hibp_sha1_prefix_suffix, VaultPayload};

/// Single breached entry finding returned to the Audit UI (never includes plaintext passwords).
#[derive(Debug, Clone, Serialize)]
pub struct GuiBreachFinding {
    pub id: String,
    pub title: String,
    pub breach_count: u64,
}

/// Checks all non-empty passwords in `payload` via HIBP k-Anonymity range API.
pub fn check_vault_breaches_gui(payload: &VaultPayload) -> Result<Vec<GuiBreachFinding>, String> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .build();
    let agent = ureq::Agent::new_with_config(config);

    let mut prefix_cache: HashMap<String, String> = HashMap::new();
    let mut findings = Vec::new();

    for entry in &payload.entries {
        if entry.password.is_empty() {
            continue;
        }
        let (prefix, suffix) = hibp_sha1_prefix_suffix(&entry.password);

        let body = if let Some(cached) = prefix_cache.get(&prefix) {
            cached
        } else {
            let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
            let mut resp = agent
                .get(&url)
                .header("Add-Padding", "true")
                .header("User-Agent", "Aegis-Vault-kAnonymity-Client/1.0")
                .call()
                .map_err(|e| format!("HIBP-Netzwerkfehler: {e}"))?;

            let text = resp
                .body_mut()
                .with_config()
                .limit(2 * 1024 * 1024)
                .read_to_string()
                .map_err(|_| "Ungültige Antwort von HIBP API.".to_owned())?;
            prefix_cache.insert(prefix.clone(), text);
            prefix_cache
                .get(&prefix)
                .ok_or_else(|| "Interner Cache-Fehler.".to_owned())?
        };

        if let Some(count) = find_suffix_count(body, suffix.as_str()) {
            if count > 0 {
                findings.push(GuiBreachFinding {
                    id: entry.id_hex(),
                    title: entry.title.clone(),
                    breach_count: count,
                });
            }
        }
    }

    Ok(findings)
}

fn find_suffix_count(response_body: &str, expected_suffix: &str) -> Option<u64> {
    let expected_bytes = expected_suffix.as_bytes();
    for line in response_body.lines() {
        let trimmed = line.trim();
        let Some((cand_suffix, count_str)) = trimmed.split_once(':') else {
            continue;
        };
        if ct_eq_bytes(cand_suffix.as_bytes(), expected_bytes) {
            if let Ok(count) = count_str.trim().parse::<u64>() {
                return Some(count);
            }
        }
    }
    None
}
