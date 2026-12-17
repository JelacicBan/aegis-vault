use data_encoding::BASE32_NOPAD;
use secrecy::{ExposeSecret, SecretBox};
use subtle::ConstantTimeEq;
use vault_os::{LockedArray, MemoryLockStatus};
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;

/// Fills `buf` with cryptographically secure random bytes from the OS CSPRNG (`getrandom`).
pub fn fill_random(buf: &mut [u8]) -> Result<(), VaultError> {
    getrandom::getrandom(buf).map_err(|_| VaultError::RngFailed)
}

/// Master password stored in `secrecy::SecretBox<str>`.
///
/// Intentionally does NOT implement `Clone`, `Debug`, or `Display`.
pub struct MasterPassword(SecretBox<str>);

impl MasterPassword {
    /// Wraps a password string in a zeroizing `SecretBox<str>`.
    pub fn new(password: String) -> Self {
        Self(SecretBox::from(password.into_boxed_str()))
    }

    /// Exposes the password slice for narrow cryptographic or validation operations.
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    /// Compares two master passwords in constant time (after length check).
    pub fn ct_eq(&self, other: &Self) -> bool {
        let a = self.expose().as_bytes();
        let b = other.expose().as_bytes();
        if a.len() != b.len() {
            return false;
        }
        bool::from(a.ct_eq(b))
    }
}

/// 128-bit (16-byte) random Secret Key stored separately from the vault file.
///
/// Backed by OS-locked memory (`VirtualLock` / `mlock`) and zeroized on drop.
/// Intentionally does NOT implement `Clone`, `Debug`, or `Display`.
pub struct SecretKey(LockedArray<16>);

impl SecretKey {
    /// Generates a fresh 128-bit random Secret Key from the OS CSPRNG.
    pub fn generate() -> Result<Self, VaultError> {
        let mut raw = [0u8; 16];
        fill_random(&mut raw)?;
        Ok(Self(LockedArray::new(&mut raw)))
    }

    /// Wraps 16 raw bytes in a locked `SecretKey`, zeroizing the caller's stack copy in place.
    pub fn from_bytes(bytes: &mut [u8; 16]) -> Self {
        Self(LockedArray::new(bytes))
    }

    /// Returns the raw 16-byte Secret Key slice.
    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Returns the OS memory-lock status for diagnostic warnings.
    pub fn lock_status(&self) -> &MemoryLockStatus {
        self.0.lock_status()
    }

    /// Constant-time equality comparison.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.as_bytes().ct_eq(other.as_bytes()))
    }

    /// Formats the 128-bit Secret Key as `AEGIS-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`.
    pub fn to_formatted(&self) -> Zeroizing<String> {
        let mut encoded = Zeroizing::new(BASE32_NOPAD.encode(self.as_bytes()));
        let mut out = Zeroizing::new(String::with_capacity(40));
        out.push_str("AEGIS");
        for chunk in encoded.as_bytes().chunks(4) {
            out.push('-');
            if let Ok(s) = std::str::from_utf8(chunk) {
                out.push_str(s);
            }
        }
        encoded.zeroize();
        out
    }

    /// Parses a formatted Secret Key (case-insensitive, ignores hyphens and whitespace).
    pub fn parse_formatted(input: &str) -> Result<Self, VaultError> {
        let trimmed = input.trim();
        let stripped = trimmed
            .strip_prefix("AEGIS-")
            .or_else(|| trimmed.strip_prefix("aegis-"))
            .unwrap_or(trimmed);

        let mut cleaned = Zeroizing::new(String::with_capacity(stripped.len()));
        for ch in stripped.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            cleaned.push(ch.to_ascii_uppercase());
        }

        let mut decoded = Zeroizing::new(
            BASE32_NOPAD
                .decode(cleaned.as_bytes())
                .map_err(|_| VaultError::InvalidSecretKey)?,
        );
        if decoded.len() != 16 {
            return Err(VaultError::InvalidSecretKey);
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self::from_bytes(&mut arr))
    }
}

/// 256-bit Key Encryption Key (KEK) derived via Argon2id + HKDF-SHA256.
///
/// Backed by OS-locked memory and zeroized on drop. No `Clone`, `Debug`, or `Display`.
pub struct KeyEncryptionKey(LockedArray<32>);

impl KeyEncryptionKey {
    pub fn from_bytes(bytes: &mut [u8; 32]) -> Self {
        Self(LockedArray::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn lock_status(&self) -> &MemoryLockStatus {
        self.0.lock_status()
    }
}

/// 256-bit random Vault Key (VK) used to encrypt and authenticate the vault payload.
///
/// Backed by OS-locked memory and zeroized on drop. No `Clone`, `Debug`, or `Display`.
pub struct VaultKey(LockedArray<32>);

impl VaultKey {
    pub fn generate() -> Result<Self, VaultError> {
        let mut raw = [0u8; 32];
        fill_random(&mut raw)?;
        Ok(Self(LockedArray::new(&mut raw)))
    }

    pub fn from_bytes(bytes: &mut [u8; 32]) -> Self {
        Self(LockedArray::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn lock_status(&self) -> &MemoryLockStatus {
        self.0.lock_status()
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.as_bytes().ct_eq(other.as_bytes()))
    }
}

/// 256-bit one-time printable Recovery Code.
///
/// Backed by OS-locked memory and zeroized on drop. No `Clone`, `Debug`, or `Display`.
pub struct RecoveryCode(LockedArray<32>);

impl RecoveryCode {
    pub fn generate() -> Result<Self, VaultError> {
        let mut raw = [0u8; 32];
        fill_random(&mut raw)?;
        Ok(Self(LockedArray::new(&mut raw)))
    }

    pub fn from_bytes(bytes: &mut [u8; 32]) -> Self {
        Self(LockedArray::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn lock_status(&self) -> &MemoryLockStatus {
        self.0.lock_status()
    }

    /// Formats the 256-bit Recovery Code into printable Base32 groups (`RCV-XXXX-...`).
    pub fn to_formatted(&self) -> Zeroizing<String> {
        let mut encoded = Zeroizing::new(BASE32_NOPAD.encode(self.as_bytes()));
        let mut out = Zeroizing::new(String::with_capacity(70));
        out.push_str("RCV");
        for chunk in encoded.as_bytes().chunks(4) {
            out.push('-');
            if let Ok(s) = std::str::from_utf8(chunk) {
                out.push_str(s);
            }
        }
        encoded.zeroize();
        out
    }

    /// Parses a formatted Recovery Code (case-insensitive, ignores hyphens and whitespace).
    pub fn parse_formatted(input: &str) -> Result<Self, VaultError> {
        let trimmed = input.trim();
        let stripped = trimmed
            .strip_prefix("RCV-")
            .or_else(|| trimmed.strip_prefix("rcv-"))
            .unwrap_or(trimmed);

        let mut cleaned = Zeroizing::new(String::with_capacity(stripped.len()));
        for ch in stripped.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            cleaned.push(ch.to_ascii_uppercase());
        }

        let mut decoded = Zeroizing::new(
            BASE32_NOPAD
                .decode(cleaned.as_bytes())
                .map_err(|_| VaultError::InvalidRecoveryCode)?,
        );
        if decoded.len() != 32 {
            return Err(VaultError::InvalidRecoveryCode);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self::from_bytes(&mut arr))
    }
}
