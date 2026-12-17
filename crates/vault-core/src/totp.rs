use data_encoding::BASE32_NOPAD;
use totp_rs::{Algorithm, TOTP};
use zeroize::Zeroizing;

use crate::error::VaultError;

const TOTP_DIGITS: usize = 6;
const TOTP_STEP_SECS: u64 = 30;
const TOTP_SKEW: u8 = 1;

fn decode_base32_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut cleaned = Zeroizing::new(String::with_capacity(raw.len()));
    for ch in raw.chars() {
        if ch == ' ' || ch == '-' || ch == '=' {
            continue;
        }
        cleaned.push(ch.to_ascii_uppercase());
    }
    if cleaned.is_empty() {
        return Err(VaultError::TotpError("empty TOTP secret".to_owned()));
    }
    let decoded = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|_| VaultError::TotpError("invalid Base32 TOTP secret".to_owned()))?;
    if decoded.len() < 10 {
        return Err(VaultError::TotpError(
            "TOTP secret must be at least 80 bits (10 bytes)".to_owned(),
        ));
    }
    Ok(Zeroizing::new(decoded))
}

/// Validates that a TOTP secret is valid Base32 and meets RFC 6238 minimum entropy requirements.
pub fn validate_totp_secret(base32_secret: &str) -> Result<(), VaultError> {
    let secret = decode_base32_secret(base32_secret)?;
    let _ = TOTP::new_unchecked(
        Algorithm::SHA1,
        TOTP_DIGITS,
        TOTP_SKEW,
        TOTP_STEP_SECS,
        secret.to_vec(),
    );
    Ok(())
}

/// Generates an RFC 6238 6-digit TOTP code for `now_unix` and returns `(code, seconds_remaining)`.
pub fn generate_totp_code(
    base32_secret: &str,
    now_unix: u64,
) -> Result<(Zeroizing<String>, u64), VaultError> {
    let secret = decode_base32_secret(base32_secret)?;
    // Use `new_unchecked` because `totp-rs::new` rejects 80-bit RFC 6238 test secrets (<128 bits),
    // while `decode_base32_secret` already validates >= 80-bit secrets cleanly.
    let totp = TOTP::new_unchecked(
        Algorithm::SHA1,
        TOTP_DIGITS,
        TOTP_SKEW,
        TOTP_STEP_SECS,
        secret.to_vec(),
    );
    let code = Zeroizing::new(totp.generate(now_unix));
    let remaining = TOTP_STEP_SECS - (now_unix % TOTP_STEP_SECS);
    Ok((code, remaining))
}
