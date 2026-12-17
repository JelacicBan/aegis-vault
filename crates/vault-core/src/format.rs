use serde::{Deserialize, Serialize};

use crate::crypto::KdfParams;
use crate::error::VaultError;
use crate::secrets::fill_random;

/// File format magic bytes (`"AEGISVLT"`).
pub const VAULT_MAGIC: [u8; 8] = *b"AEGISVLT";
/// Legacy single-slot binary vault format version (`v0.1.0`–`v0.3.0`).
pub const VAULT_VERSION_V1: u16 = 1;
/// Current dual-slot binary vault format version (`v0.4.0+`) with indistinguishable
/// secondary (Duress / Tarn-Tresor) slot and 8 KiB payload padding.
pub const VAULT_VERSION: u16 = 2;
/// Hard upper bound for serialized header length (bytes).
pub const MAX_HEADER_BYTES: usize = 4_096;
/// Hard upper bound for each encrypted payload ciphertext length (64 MiB).
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
/// Minimum ciphertext length (16-byte Poly1305 authentication tag).
pub const MIN_CIPHERTEXT_BYTES: usize = 16;
/// Payload plaintext padding bucket size (8 KiB) to hide exact entry count and make
/// chaff vs. real secondary vaults indistinguishable in length.
pub const PAYLOAD_BUCKET_BYTES: usize = 8_192;
/// Default chaff ciphertext size matching a single 8 KiB padded AEAD payload.
pub const DEFAULT_CHAFF_CIPHERTEXT_BYTES: usize = PAYLOAD_BUCKET_BYTES + MIN_CIPHERTEXT_BYTES;
/// Total maximum vault file size accepted from disk (supports two 64 MiB slots + framing).
pub const MAX_VAULT_FILE_BYTES: usize =
    8 + 2 + 4 + MAX_HEADER_BYTES + 4 + MAX_PAYLOAD_BYTES + 4 + MAX_PAYLOAD_BYTES;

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

/// Fixed-size secondary key slot always present on the wire in `VaultFormat v2`.
///
/// When no Duress (Tarn-Tresor) vault is configured, all 128 bytes are filled with CSPRNG
/// random chaff — computationally indistinguishable from a real XChaCha20-Poly1305 key slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecondaryKeySlot {
    pub kdf_salt: [u8; 32],
    pub wrap_nonce: [u8; 24],
    /// 32-byte Vault Key + 16-byte Poly1305 tag = 48 bytes (or CSPRNG chaff).
    #[serde(with = "serde_bytes_48")]
    pub wrapped_vk: [u8; 48],
    pub payload_nonce: [u8; 24],
}

impl SecondaryKeySlot {
    /// Generates an indistinguishable CSPRNG chaff secondary slot.
    pub fn random_chaff() -> Result<Self, VaultError> {
        let mut kdf_salt = [0u8; 32];
        let mut wrap_nonce = [0u8; 24];
        let mut wrapped_vk = [0u8; 48];
        let mut payload_nonce = [0u8; 24];
        fill_random(&mut kdf_salt)?;
        fill_random(&mut wrap_nonce)?;
        fill_random(&mut wrapped_vk)?;
        fill_random(&mut payload_nonce)?;
        Ok(Self {
            kdf_salt,
            wrap_nonce,
            wrapped_vk,
            payload_nonce,
        })
    }
}

/// Generates CSPRNG chaff bytes matching a realistic 8-KiB-padded AEAD payload ciphertext.
pub fn random_chaff_ciphertext(len: usize) -> Result<Vec<u8>, VaultError> {
    let clamped = len.clamp(DEFAULT_CHAFF_CIPHERTEXT_BYTES, MAX_PAYLOAD_BYTES);
    let mut buf = vec![0u8; clamped];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// Fixed-structure authenticated primary vault header (no unbounded vectors or strings).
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

/// Wire header serialized inside `VaultFormat v2` files.
/// Always contains both the primary header and the fixed-size secondary slot (no `Option` tag).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VaultHeaderV2Wire {
    primary: VaultHeader,
    secondary: SecondaryKeySlot,
}

/// Parsed binary representation of an encrypted vault file (`v1` or `v2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultFile {
    pub version: u16,
    pub header: VaultHeader,
    /// Present for `VaultFormat v2` (real Duress slot or CSPRNG chaff); `None` for legacy `v1`.
    pub secondary_slot: Option<SecondaryKeySlot>,
    pub payload_ciphertext: Vec<u8>,
    /// Present (`>= 16` bytes) for `VaultFormat v2` (real Duress payload or CSPRNG chaff);
    /// empty for legacy `v1`.
    pub secondary_ciphertext: Vec<u8>,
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

    /// Builds Associated Data (AAD) for the secondary (Duress) Key Envelope in `VaultFormat v2`.
    /// Intentionally independent of the primary slot's salt/nonce so changing the primary
    /// password or rotating the primary key does not invalidate the secondary slot.
    pub fn secondary_key_envelope_aad(
        version: u16,
        vault_id: &[u8; 16],
        kdf_params: KdfParams,
        secondary: &SecondaryKeySlot,
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(128);
        aad.extend_from_slice(&VAULT_MAGIC);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(b"KEY-ENV-SEC!");
        aad.extend_from_slice(vault_id);
        aad.extend_from_slice(&kdf_params.memory_kib.to_le_bytes());
        aad.extend_from_slice(&kdf_params.iterations.to_le_bytes());
        aad.extend_from_slice(&kdf_params.parallelism.to_le_bytes());
        aad.extend_from_slice(&secondary.kdf_salt);
        aad.extend_from_slice(&secondary.wrap_nonce);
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
    /// and payload nonce for the encrypted Primary Vault Payload.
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

    /// Builds Associated Data (AAD) for the encrypted Secondary (Duress) Payload in `VaultFormat v2`.
    pub fn secondary_payload_envelope_aad(
        version: u16,
        vault_id: &[u8; 16],
        payload_nonce: &[u8; 24],
    ) -> Vec<u8> {
        let mut aad = Vec::with_capacity(64);
        aad.extend_from_slice(&VAULT_MAGIC);
        aad.extend_from_slice(&version.to_le_bytes());
        aad.extend_from_slice(b"PAYLOAD-SEC!");
        aad.extend_from_slice(vault_id);
        aad.extend_from_slice(payload_nonce);
        aad
    }

    /// Serializes the vault file into its framed binary representation (`v1` or `v2`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        if self.version != VAULT_VERSION_V1 && self.version != VAULT_VERSION {
            return Err(VaultError::InvalidFormat(format!(
                "unsupported vault version {}",
                self.version
            )));
        }
        self.header.kdf_params.validate()?;

        let header_bytes = match self.version {
            VAULT_VERSION_V1 => {
                postcard::to_allocvec(&self.header).map_err(|_| VaultError::SerializationFailed)?
            }
            VAULT_VERSION => {
                let Some(ref secondary) = self.secondary_slot else {
                    return Err(VaultError::InvalidFormat(
                        "v2 vault missing secondary key slot".to_owned(),
                    ));
                };
                let wire = VaultHeaderV2Wire {
                    primary: self.header.clone(),
                    secondary: secondary.clone(),
                };
                postcard::to_allocvec(&wire).map_err(|_| VaultError::SerializationFailed)?
            }
            _ => unreachable!(),
        };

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

        if self.version == VAULT_VERSION {
            if self.secondary_ciphertext.len() < MIN_CIPHERTEXT_BYTES {
                return Err(VaultError::InvalidFormat(
                    "secondary ciphertext shorter than AEAD tag".to_owned(),
                ));
            }
            if self.secondary_ciphertext.len() > MAX_PAYLOAD_BYTES {
                return Err(VaultError::SizeLimitExceeded(
                    "secondary ciphertext exceeds limit".to_owned(),
                ));
            }
        }

        let header_len = u32::try_from(header_bytes.len())
            .map_err(|_| VaultError::SizeLimitExceeded("header length overflow".to_owned()))?;
        let payload_len = u32::try_from(self.payload_ciphertext.len())
            .map_err(|_| VaultError::SizeLimitExceeded("payload length overflow".to_owned()))?;

        let extra_v2 = if self.version == VAULT_VERSION {
            4 + self.secondary_ciphertext.len()
        } else {
            0
        };
        let total_len =
            8 + 2 + 4 + header_bytes.len() + 4 + self.payload_ciphertext.len() + extra_v2;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&VAULT_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&header_len.to_le_bytes());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&self.payload_ciphertext);
        if self.version == VAULT_VERSION {
            let sec_len = u32::try_from(self.secondary_ciphertext.len()).map_err(|_| {
                VaultError::SizeLimitExceeded("secondary payload length overflow".to_owned())
            })?;
            out.extend_from_slice(&sec_len.to_le_bytes());
            out.extend_from_slice(&self.secondary_ciphertext);
        }
        Ok(out)
    }

    /// Parses and strictly validates an untrusted byte slice as a `VaultFile` (`v1` or `v2`).
    ///
    /// Enforces magic bytes, version, hard header/payload size limits, exact-EOF framing,
    /// and Argon2id KDF lower/upper bounds. Designed to be safely fuzz-tested on arbitrary inputs.
    #[allow(clippy::too_many_lines)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_VAULT_FILE_BYTES {
            return Err(VaultError::SizeLimitExceeded(
                "vault file exceeds maximum size".to_owned(),
            ));
        }
        // Minimum envelope: magic(8) + version(2) + header_len(4) + payload_len(4) = 18
        if bytes.len() < 18 {
            return Err(VaultError::InvalidFormat("file too short".to_owned()));
        }

        if bytes[..8] != VAULT_MAGIC {
            return Err(VaultError::InvalidFormat("invalid magic bytes".to_owned()));
        }

        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != VAULT_VERSION_V1 && version != VAULT_VERSION {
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
        let (header, secondary_slot) = match version {
            VAULT_VERSION_V1 => {
                let (h, rem): (VaultHeader, &[u8]) = postcard::take_from_bytes(header_slice)
                    .map_err(|_| VaultError::InvalidFormat("malformed v1 header".to_owned()))?;
                if !rem.is_empty() {
                    return Err(VaultError::InvalidFormat(
                        "trailing bytes inside header".to_owned(),
                    ));
                }
                (h, None)
            }
            VAULT_VERSION => {
                let (wire, rem): (VaultHeaderV2Wire, &[u8]) =
                    postcard::take_from_bytes(header_slice)
                        .map_err(|_| VaultError::InvalidFormat("malformed v2 header".to_owned()))?;
                if !rem.is_empty() {
                    return Err(VaultError::InvalidFormat(
                        "trailing bytes inside header".to_owned(),
                    ));
                }
                (wire.primary, Some(wire.secondary))
            }
            _ => unreachable!(),
        };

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

        let payload_end = payload_len_end
            .checked_add(payload_len)
            .ok_or_else(|| VaultError::InvalidFormat("payload length overflow".to_owned()))?;

        if version == VAULT_VERSION_V1 {
            if bytes.len() != payload_end {
                return Err(VaultError::InvalidFormat(
                    "payload length does not match file size (truncated or trailing bytes)"
                        .to_owned(),
                ));
            }
            let payload_ciphertext = bytes[payload_len_end..payload_end].to_vec();
            return Ok(Self {
                version,
                header,
                secondary_slot: None,
                payload_ciphertext,
                secondary_ciphertext: Vec::new(),
            });
        }

        // VaultFormat v2: secondary_len(4) + secondary_ciphertext
        let sec_len_end = payload_end
            .checked_add(4)
            .ok_or_else(|| VaultError::InvalidFormat("secondary framing overflow".to_owned()))?;
        if bytes.len() < sec_len_end {
            return Err(VaultError::InvalidFormat(
                "truncated secondary payload length".to_owned(),
            ));
        }
        let sec_len = u32::from_le_bytes([
            bytes[payload_end],
            bytes[payload_end + 1],
            bytes[payload_end + 2],
            bytes[payload_end + 3],
        ]) as usize;
        if sec_len < MIN_CIPHERTEXT_BYTES {
            return Err(VaultError::InvalidFormat(
                "secondary payload length below minimum AEAD tag size".to_owned(),
            ));
        }
        if sec_len > MAX_PAYLOAD_BYTES {
            return Err(VaultError::SizeLimitExceeded(format!(
                "secondary payload length {sec_len} exceeds maximum {MAX_PAYLOAD_BYTES}"
            )));
        }
        let expected_total = sec_len_end
            .checked_add(sec_len)
            .ok_or_else(|| VaultError::InvalidFormat("secondary length overflow".to_owned()))?;
        if bytes.len() != expected_total {
            return Err(VaultError::InvalidFormat(
                "vault file length does not match framing (truncated or trailing bytes)".to_owned(),
            ));
        }

        let payload_ciphertext = bytes[payload_len_end..payload_end].to_vec();
        let secondary_ciphertext = bytes[sec_len_end..expected_total].to_vec();

        Ok(Self {
            version,
            header,
            secondary_slot,
            payload_ciphertext,
            secondary_ciphertext,
        })
    }
}
