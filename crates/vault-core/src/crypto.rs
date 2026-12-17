use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::secrets::{fill_random, KeyEncryptionKey, MasterPassword, RecoveryCode, SecretKey};

/// Minimum Argon2id memory cost enforced on open (64 MiB = 65,536 KiB).
pub const MIN_MEMORY_KIB: u32 = 65_536;
/// Maximum Argon2id memory cost accepted on open (2 GiB, anti-DoS/OOM guard).
pub const MAX_MEMORY_KIB: u32 = 2_097_152;
/// Minimum Argon2id iterations enforced on open.
pub const MIN_ITERATIONS: u32 = 3;
/// Maximum Argon2id iterations accepted on open (anti-DoS guard).
pub const MAX_ITERATIONS: u32 = 32;
/// Minimum Argon2id lanes (parallelism) enforced on open.
pub const MIN_PARALLELISM: u32 = 4;
/// Maximum Argon2id lanes accepted on open.
pub const MAX_PARALLELISM: u32 = 16;

/// Minimum required length for a master password.
pub const MIN_PASSWORD_LENGTH: usize = 14;
/// Minimum required `zxcvbn` score (0..=4) for a master password.
pub const MIN_ZXCVBN_SCORE: u8 = 4;

const KEK_HKDF_INFO: &[u8] = b"aegis-vault/v1/kek";
const RECOVERY_HKDF_INFO: &[u8] = b"aegis-vault/v1/recovery-kek";

/// Argon2id parameters persisted in the authenticated vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// Returns the baseline minimum-security parameters (64 MiB, 3 iterations, 4 lanes).
    pub const fn minimum() -> Self {
        Self {
            memory_kib: MIN_MEMORY_KIB,
            iterations: MIN_ITERATIONS,
            parallelism: MIN_PARALLELISM,
        }
    }

    /// Enforces both lower bounds (anti-downgrade) and upper bounds (anti-DoS).
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.memory_kib < MIN_MEMORY_KIB {
            return Err(VaultError::InvalidKdfParams(format!(
                "memory_kib {} is below minimum {}",
                self.memory_kib, MIN_MEMORY_KIB
            )));
        }
        if self.memory_kib > MAX_MEMORY_KIB {
            return Err(VaultError::InvalidKdfParams(format!(
                "memory_kib {} exceeds maximum {}",
                self.memory_kib, MAX_MEMORY_KIB
            )));
        }
        if self.iterations < MIN_ITERATIONS {
            return Err(VaultError::InvalidKdfParams(format!(
                "iterations {} is below minimum {}",
                self.iterations, MIN_ITERATIONS
            )));
        }
        if self.iterations > MAX_ITERATIONS {
            return Err(VaultError::InvalidKdfParams(format!(
                "iterations {} exceeds maximum {}",
                self.iterations, MAX_ITERATIONS
            )));
        }
        if self.parallelism < MIN_PARALLELISM {
            return Err(VaultError::InvalidKdfParams(format!(
                "parallelism {} is below minimum {}",
                self.parallelism, MIN_PARALLELISM
            )));
        }
        if self.parallelism > MAX_PARALLELISM {
            return Err(VaultError::InvalidKdfParams(format!(
                "parallelism {} exceeds maximum {}",
                self.parallelism, MAX_PARALLELISM
            )));
        }
        Ok(())
    }

    /// Calibrates Argon2id parameters on the current machine targeting 0.5–1.0 seconds,
    /// while never falling below the enforced minimums (64 MiB, 3 iterations, 4 lanes).
    pub fn calibrate() -> Result<Self, VaultError> {
        const TARGET_MIN: Duration = Duration::from_millis(500);
        const TARGET_MAX: Duration = Duration::from_millis(1_000);
        const MAX_CAL_MEMORY_KIB: u32 = 262_144; // 256 MiB calibration ceiling
        const MAX_CAL_ITERATIONS: u32 = 12;

        let mut candidate = Self::minimum();
        let probe_pw = b"aegis-vault-kdf-calibration-probe";
        let probe_salt = [0x42u8; 32];

        loop {
            let start = Instant::now();
            let _ = derive_argon2id(probe_pw, &probe_salt, candidate)?;
            let elapsed = start.elapsed();

            if elapsed >= TARGET_MIN {
                // If scaling jumped well above 1 s on the last step, keep current safe value.
                if elapsed <= TARGET_MAX || candidate == Self::minimum() {
                    return Ok(candidate);
                }
                return Ok(candidate);
            }

            // First prefer doubling memory up to 256 MiB, then increase iterations.
            if candidate.memory_kib < MAX_CAL_MEMORY_KIB {
                let next_mem = candidate.memory_kib.saturating_mul(2).min(MAX_CAL_MEMORY_KIB);
                let prev = candidate;
                candidate.memory_kib = next_mem;
                let probe_start = Instant::now();
                let _ = derive_argon2id(probe_pw, &probe_salt, candidate)?;
                if probe_start.elapsed() > TARGET_MAX {
                    // Revert to previous if doubling memory overshot >1s and tune iterations instead.
                    candidate = prev;
                    if candidate.iterations < MAX_CAL_ITERATIONS {
                        candidate.iterations += 1;
                    } else {
                        return Ok(candidate);
                    }
                }
            } else if candidate.iterations < MAX_CAL_ITERATIONS {
                candidate.iterations += 1;
            } else {
                return Ok(candidate);
            }
        }
    }
}

/// Validates master password strength: minimum 14 characters and `zxcvbn` score 4.
pub fn validate_master_password(
    password: &MasterPassword,
    user_inputs: &[&str],
) -> Result<u8, VaultError> {
    let pw = password.expose();
    let char_count = pw.chars().count();
    if char_count < MIN_PASSWORD_LENGTH {
        return Err(VaultError::WeakMasterPassword(format!(
            "must be at least {MIN_PASSWORD_LENGTH} characters (got {char_count})"
        )));
    }
    let estimate = zxcvbn::zxcvbn(pw, user_inputs);
    let score = u8::from(estimate.score());
    if score < MIN_ZXCVBN_SCORE {
        let suggestion = estimate
            .feedback()
            .and_then(zxcvbn::feedback::Feedback::warning)
            .map_or_else(
                || "use a longer, less predictable passphrase".to_owned(),
                |w| w.to_string(),
            );
        return Err(VaultError::WeakMasterPassword(format!(
            "zxcvbn score {score}/4 is below required {MIN_ZXCVBN_SCORE}/4 ({suggestion})"
        )));
    }
    Ok(score)
}

/// Runs Argon2id (v0x13) producing a 32-byte key in `Zeroizing`.
///
/// Enforces `params.validate()` so downgraded parameters are always rejected.
pub fn derive_argon2id(
    password: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    params.validate()?;
    derive_argon2id_unchecked_bounds(password, salt, params.memory_kib, params.iterations, params.parallelism)
}

/// Low-level Argon2id helper used internally and by official RFC 9106 test vectors
/// (which specify small test parameters below production minimums).
pub fn derive_argon2id_unchecked_bounds(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let a2_params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|_| VaultError::KdfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
    let mut output = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt, output.as_mut())
        .map_err(|_| VaultError::KdfFailed)?;
    Ok(output)
}

/// Derives the 256-bit Key Encryption Key (KEK) from Master Password + 128-bit Secret Key
/// using Argon2id followed by HKDF-SHA256.
pub fn derive_kek(
    password: &MasterPassword,
    secret_key: &SecretKey,
    salt: &[u8; 32],
    params: KdfParams,
) -> Result<KeyEncryptionKey, VaultError> {
    let argon2_out = derive_argon2id(password.expose().as_bytes(), salt, params)?;

    let mut ikm = Zeroizing::new([0u8; 48]);
    ikm[..32].copy_from_slice(argon2_out.as_slice());
    ikm[32..].copy_from_slice(secret_key.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(salt), ikm.as_slice());
    let mut kek_bytes = Zeroizing::new([0u8; 32]);
    hk.expand(KEK_HKDF_INFO, kek_bytes.as_mut())
        .map_err(|_| VaultError::KdfFailed)?;

    Ok(KeyEncryptionKey::from_bytes(&mut kek_bytes))
}

/// Derives a 256-bit recovery KEK from a 256-bit high-entropy `RecoveryCode` via HKDF-SHA256.
pub fn derive_recovery_kek(
    code: &RecoveryCode,
    salt: &[u8; 32],
) -> Result<KeyEncryptionKey, VaultError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), code.as_bytes());
    let mut kek_bytes = Zeroizing::new([0u8; 32]);
    hk.expand(RECOVERY_HKDF_INFO, kek_bytes.as_mut())
        .map_err(|_| VaultError::KdfFailed)?;
    Ok(KeyEncryptionKey::from_bytes(&mut kek_bytes))
}

/// Generates a fresh 192-bit (24-byte) random nonce for XChaCha20-Poly1305.
pub fn generate_nonce() -> Result<[u8; 24], VaultError> {
    let mut nonce = [0u8; 24];
    fill_random(&mut nonce)?;
    Ok(nonce)
}

/// Encrypts `plaintext` with XChaCha20-Poly1305 authenticating `aad`.
pub fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)
}

/// Decrypts and authenticates `ciphertext` with XChaCha20-Poly1305 and `aad`.
pub fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    let plain = cipher
        .decrypt(
            xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plain))
}

/// Constant-time byte-slice comparison using `subtle`.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}
