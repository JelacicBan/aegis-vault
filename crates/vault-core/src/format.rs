use serde::{Deserialize, Serialize};

use crate::crypto::KdfParams;
use crate::error::VaultError;

/// File format magic bytes (`"AEGISVLT"`).
pub const VAULT_MAGIC: [u8; 8] = *b"AEGISVLT";
/// Current binary vault format version.
pub const VAULT_VERSION: u16 = 1;
/// Hard upper bound for serialized header length (bytes).
pub const MAX_HEADER_BYTES: usize = 4_096;
/// Hard upper bound for encrypted payload ciphertext length (64 MiB).
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
/// Minimum ciphertext length (16-byte Poly1305 authentication tag).
pub const MIN_CIPHERTEXT_BYTES: usize = 16;
/// Total maximum vault file size accepted from disk.
pub const MAX_VAULT_FILE_BYTES: usize = 8 + 2 + 4 + MAX_HEADER_BYTES + 4 + MAX_PAYLOAD_BYTES;

mod serde_bytes_48 {
    use serde::de::{Error, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 48], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tup = serializer.serialize_tuple(48)?;
        for b in bytes {
            tup.serialize_element(b)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 48], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Array48Visitor;
        impl<'de> Visitor<'de> for Array48Visitor {
            type Value = [u8; 48];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a fixed 48-byte array")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut arr = [0u8; 48];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::invalid_length(i, &self))?;
                }
                Ok(arr)
            }
        }
        deserializer.deserialize_tuple(48, Array48Visitor)
    }
}

/// Optional one-time printable recovery slot stored in the vault header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySlot {
    pub salt: [u8; 32],
    pub nonce: [u8; 24],
    /// 32-byte Vault Key + 16-byte Poly1305 tag = 48 bytes.
    #[serde(with = "serde_bytes_48")]
    pub wrapped_vk: [u8; 48],
}

/// Fixed-structure authenticated vault header (no unbounded vectors or strings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub vault_id: [u8; 16],
    pub key_generation: u64,
    pub kdf_params: KdfParams,
    pub kdf_salt: [u8; 32],
    pub wrap_nonce: [u8; 24],
    /// 32-byte Vault Key + 16-byte Poly1305 tag = 48 bytes.
    #[serde(with = "serde_bytes_48")]
    pub wrapped_vk: [u8; 48],
    pub payload_nonce: [u8; 24],
    pub recovery_slot: Option<RecoverySlot>,
}

/// Parsed binary representation of an encrypted vault file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultFile {
    pub version: u16,
    pub header: VaultHeader,
    pub payload_ciphertext: Vec<u8>,
}

impl VaultFile {
    /// Builds Associated Data (AAD) authenticating magic, version, vault ID, key generation,
    /// KDF parameters, KDF salt, wrap nonce, and recovery slot for the primary Key Envelope.
    pub fn key_envelope_aad(version: u16, header: &VaultHeader) -> Vec<u8> {
        let mut aad = Vec::with_capacity(224);
        aad.extend_from_slice(&VAULT_MAGIC);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(b"KEY-ENVELOPE");
        aad.extend_from_slice(&header.vault_id);
        aad.extend_from_slice(&header.key_generation.to_le_bytes());
        aad.extend_from_slice(&header.kdf_params.memory_kib.to_le_bytes());
        aad.extend_from_slice(&header.kdf_params.iterations.to_le_bytes());
        aad.extend_from_slice(&header.kdf_params.parallelism.to_le_bytes());
        aad.extend_from_slice(&header.kdf_salt);
        aad.extend_from_slice(&header.wrap_nonce);
        match &header.recovery_slot {
            None => aad.push(0u8),
            Some(slot) => {
                aad.push(1u8);
                aad.extend_from_slice(&slot.salt);
                aad.extend_from_slice(&slot.nonce);
                aad.extend_from_slice(&slot.wrapped_vk);
            }
        }
        aad
    }

    /// Builds Associated Data (AAD) for the one-time Recovery Slot Key Envelope.
    pub fn recovery_envelope_aad(
        version: u16,
        vault_id: &[u8; 16],
        key_generation: u64,
        recovery_salt: &[u8; 32],
        recovery_nonce: &[u8; 24],
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(112);
        aad.extend_from_slice(&VAULT_MAGIC);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(b"RECOVERY-ENV");
        aad.extend_from_slice(vault_id);
        aad.extend_from_slice(&key_generation.to_le_bytes());
        aad.extend_from_slice(recovery_salt);
        aad.extend_from_slice(recovery_nonce);
        aad
    }

    /// Builds Associated Data (AAD) authenticating magic, version, vault ID, key generation,
    /// and payload nonce for the encrypted Vault Payload.
    pub fn payload_envelope_aad(
        version: u16,
        vault_id: &[u8; 16],
        key_generation: u64,
        payload_nonce: &[u8; 24],
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(72);
        aad.extend_from_slice(&VAULT_MAGIC);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(b"PAYLOAD-ENV!");
        aad.extend_from_slice(vault_id);
        aad.extend_from_slice(&key_generation.to_le_bytes());
        aad.extend_from_slice(payload_nonce);
        aad
    }

    /// Serializes the vault file into its framed binary representation.
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        if self.version != VAULT_VERSION {
            return Err(VaultError::InvalidFormat(format!(
                "unsupported vault version {}",
                self.version
            )));
        }
        self.header.kdf_params.validate()?;

        let header_bytes =
            postcard::to_allocvec(&self.header).map_err(|_| VaultError::SerializationFailed)?;
        if header_bytes.len() > MAX_HEADER_BYTES {
            return Err(VaultError::SizeLimitExceeded(
                "serialized header exceeds limit".to_owned(),
            ));
        }
        if self.payload_ciphertext.len() < MIN_CIPHERTEXT_BYTES {
            return Err(VaultError::InvalidFormat(
                "payload ciphertext shorter than AEAD tag".to_owned(),
            ));
        }
        if self.payload_ciphertext.len() > MAX_PAYLOAD_BYTES {
            return Err(VaultError::SizeLimitExceeded(
                "payload ciphertext exceeds limit".to_owned(),
            ));
        }

        let header_len = u32::try_from(header_bytes.len())
            .map_err(|_| VaultError::SizeLimitExceeded("header length overflow".to_owned()))?;
        let payload_len = u32::try_from(self.payload_ciphertext.len())
            .map_err(|_| VaultError::SizeLimitExceeded("payload length overflow".to_owned()))?;

        let total_len = 8 + 2 + 4 + header_bytes.len() + 4 + self.payload_ciphertext.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&VAULT_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&header_len.to_le_bytes());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&self.payload_ciphertext);
        Ok(out)
    }

    /// Parses and strictly validates an untrusted byte slice as a `VaultFile`.
    ///
    /// Enforces magic bytes, version, hard header/payload size limits, exact-EOF framing,
    /// and Argon2id KDF lower/upper bounds. Designed to be safely fuzz-tested on arbitrary inputs.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::SizeLimitExceeded(
                "vault file exceeds maximum size".to_owned(),
            ));
        }
        // Minimum header envelope: magic(8) + version(2) + header_len(4) + payload_len(4) = 18
        if bytes.len() < 18 {
            return Err(VaultError::InvalidFormat("file too short".to_owned()));
        }

        if bytes[..8] != VAULT_MAGIC {
            return Err(VaultError::InvalidFormat("invalid magic bytes".to_owned()));
        }

        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != VAULT_VERSION {
            return Err(VaultError::InvalidFormat(format!(
                "unsupported vault version {version}"
            )));
        }

        let header_len = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
        if header_len == 0 || header_len > MAX_HEADER_BYTES {
            return Err(VaultError::SizeLimitExceeded(format!(
                "header length {header_len} out of bounds (1..={MAX_HEADER_BYTES})"
            )));
        }

        let header_end = 14usize
            .checked_add(header_len)
            .ok_or_else(|| VaultError::InvalidFormat("header length overflow".to_owned()))?;
        let payload_len_end = header_end
            .checked_add(4)
            .ok_or_else(|| VaultError::InvalidFormat("header framing overflow".to_owned()))?;
        if bytes.len() < payload_len_end {
            return Err(VaultError::InvalidFormat("truncated header".to_owned()));
        }

        let header_slice = &bytes[14..header_end];
        let (header, remaining_header): (VaultHeader, &[u8]) =
            postcard::take_from_bytes(header_slice)
                .map_err(|_| VaultError::InvalidFormat("malformed header".to_owned()))?;
        if !remaining_header.is_empty() {
            return Err(VaultError::InvalidFormat(
                "trailing bytes inside header".to_owned(),
            ));
        }

        // Enforce KDF lower & upper bounds immediately (anti-downgrade + anti-DoS).
        header.kdf_params.validate()?;

        let payload_len = u32::from_le_bytes([
            bytes[header_end],
            bytes[header_end + 1],
            bytes[header_end + 2],
            bytes[header_end + 3],
        ]) as usize;

        if payload_len < MIN_CIPHERTEXT_BYTES {
            return Err(VaultError::InvalidFormat(
                "payload length below minimum AEAD tag size".to_owned(),
            ));
        }
        if payload_len > MAX_PAYLOAD_BYTES {
            return Err(VaultError::SizeLimitExceeded(format!(
                "payload length {payload_len} exceeds maximum {MAX_PAYLOAD_BYTES}"
            )));
        }

        let expected_total = payload_len_end
            .checked_add(payload_len)
            .ok_or_else(|| VaultError::InvalidFormat("payload length overflow".to_owned()))?;
        if bytes.len() != expected_total {
            return Err(VaultError::InvalidFormat(
                "payload length does not match file size (truncated or trailing bytes)".to_owned(),
            ));
        }

        let payload_ciphertext = bytes[payload_len_end..expected_total].to_vec();

        Ok(Self {
            version,
            header,
            payload_ciphertext,
        })
    }
}
