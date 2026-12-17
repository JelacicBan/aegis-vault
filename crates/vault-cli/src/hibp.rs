use std::collections::HashMap;
use std::time::Duration;

use thiserror::Error;
use vault_core::{ct_eq_bytes, hibp_sha1_prefix_suffix, VaultPayload};

/// Errors specific to the optional HIBP k-Anonymity client.
#[derive(Debug, Error)]
pub enum HibpError {
    #[error("network request to HIBP failed: {0}")]
    Transport(String),
    #[error("invalid response from HIBP API")]
    InvalidResponse,
}

/// Breach finding for a single vault entry. Never embeds plaintext passwords.
#[derive(Debug, Clone)]
pub struct BreachFinding {
    pub entry_id: String,
    pub title: String,
    pub breach_count: u64,
}

/// Checks all vault entries against the Have I Been Pwned k-Anonymity API using TLS (`rustls`).
///
/// SECURITY:
/// - Only called after explicit user opt-in consent.
/// - Only the first 5 uppercase hex chars of the SHA-1 digest are sent to
///   `https://api.pwnedpasswords.com/range/<PREFIX>` with `Add-Padding: true`.
/// - Suffix matching is performed locally using constant-time byte comparison (`subtle`).
pub fn check_vault_breaches(payload: &VaultPayload) -> Result<Vec<BreachFinding>, HibpError> {
    // `ring` is retained as the rustls crypto provider for portable Windows/Linux builds
    // without requiring aws-lc-sys native CMake toolchains.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .build();
    let agent = ureq::Agent::new_with_config(config);

    // Cache responses per 5-char prefix within this single run to avoid duplicate queries.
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
                .header("User-Agent", "Aegis-Vault-kAnonymity-Client/0.1")
                .call()
                .map_err(|e| HibpError::Transport(e.to_string()))?;

            let text = resp
                .body_mut()
                .with_config()
                .limit(2 * 1024 * 1024)
                .read_to_string()
                .map_err(|_| HibpError::InvalidResponse)?;
            prefix_cache.insert(prefix.clone(), text);
            prefix_cache
                .get(&prefix)
                .ok_or(HibpError::InvalidResponse)?
        };

        if let Some(count) = find_suffix_count(body, suffix.as_str()) {
            if count > 0 {
                findings.push(BreachFinding {
                    entry_id: entry.short_id(),
                    title: entry.title.clone(),
                    breach_count: count,
                });
            }
        }
    }

    Ok(findings)
}

/// Parses an HIBP range response body and searches for `expected_suffix` in constant time.
pub fn find_suffix_count(response_body: &str, expected_suffix: &str) -> Option<u64> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hibp_range_body_and_ignores_padding() {
        let sample = "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n";
        assert_eq!(
            find_suffix_count(sample, "0018A45C4D1DEF81644B54AB7F969B88D65"),
            Some(0)
        );
        assert_eq!(
            find_suffix_count(sample, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            Some(3_861_493)
        );
        assert_eq!(
            find_suffix_count(sample, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            None
        );
    }
}
