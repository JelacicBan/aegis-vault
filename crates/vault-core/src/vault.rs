use zeroize::Zeroizing;

use crate::crypto::{
    aead_decrypt, aead_encrypt, derive_kek, derive_recovery_kek, generate_nonce,
    validate_master_password, KdfParams,
};
use crate::error::VaultError;
use crate::format::{
    random_chaff_ciphertext, RecoverySlot, SecondaryKeySlot, VaultFile, VaultHeader,
    DEFAULT_CHAFF_CIPHERTEXT_BYTES, PAYLOAD_BUCKET_BYTES, VAULT_VERSION, VAULT_VERSION_V1,
};
use crate::model::{current_unix_timestamp, VaultEntry, VaultPayload, VaultPayloadV1};
use crate::secrets::{fill_random, MasterPassword, RecoveryCode, SecretKey, VaultKey};

/// Active slot mode of an unlocked vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultMode {
    /// Primary (real) vault slot.
    Primary,
    /// Secondary Duress (Tarn-Tresor) decoy slot — preserves primary ciphertext untouched.
    Duress,
}

/// An unlocked vault held in memory.
///
/// The `vault_key` resides in OS-locked memory (`VirtualLock` / `mlock`) and is deterministically
/// zeroized together with the decrypted `payload` upon drop (Lock / Auto-Lock / Dead-Man's Switch).
pub struct UnlockedVault {
    file_version: u16,
    mode: VaultMode,
    header: VaultHeader,
    secondary_slot: SecondaryKeySlot,
    vault_key: VaultKey,
    payload: VaultPayload,
    /// When in `Primary` mode, holds `secondary_ciphertext` (Duress payload or CSPRNG chaff).
    /// When in `Duress` mode, holds `payload_ciphertext` (untouched real vault ciphertext).
    other_ciphertext: Vec<u8>,
    lock_warnings: Vec<String>,
}

impl UnlockedVault {
    /// Creates a brand-new `VaultFormat v2` encrypted vault with a freshly generated 128-bit
    /// `SecretKey`, 256-bit `VaultKey`, indistinguishable CSPRNG secondary slot/chaff, and
    /// optional one-time printable `RecoveryCode`.
    pub fn create(
        master_password: &MasterPassword,
        kdf_params: KdfParams,
        enable_recovery: bool,
    ) -> Result<(Self, SecretKey, Option<RecoveryCode>, VaultFile), VaultError> {
        validate_master_password(master_password, &[])?;
        kdf_params.validate()?;

        let mut lock_warnings = Vec::new();
        let secret_key = SecretKey::generate()?;
        if let Some(w) = secret_key.lock_status().warning() {
            lock_warnings.push(format!("SecretKey memory lock warning: {w}"));
        }

        let vault_key = VaultKey::generate()?;
        if let Some(w) = vault_key.lock_status().warning() {
            lock_warnings.push(format!("VaultKey memory lock warning: {w}"));
        }

        let mut vault_id = [0u8; 16];
        fill_random(&mut vault_id)?;
        let key_generation = 1u64;

        let (recovery_code, recovery_slot) = if enable_recovery {
            let code = RecoveryCode::generate()?;
            if let Some(w) = code.lock_status().warning() {
                lock_warnings.push(format!("RecoveryCode memory lock warning: {w}"));
            }
            let slot = wrap_vk_for_recovery(
                VAULT_VERSION,
                vault_id,
                key_generation,
                &vault_key,
                &code,
            )?;
            (Some(code), Some(slot))
        } else {
            (None, None)
        };

        let mut kdf_salt = [0u8; 32];
        fill_random(&mut kdf_salt)?;
        let wrap_nonce = generate_nonce()?;
        let payload_nonce = generate_nonce()?;

        let kek = derive_kek(master_password, &secret_key, &kdf_salt, kdf_params)?;
        if let Some(w) = kek.lock_status().warning() {
            lock_warnings.push(format!("KEK memory lock warning: {w}"));
        }

        let mut header = VaultHeader {
            vault_id,
            key_generation,
            kdf_params,
            kdf_salt,
            wrap_nonce,
            wrapped_vk: [0u8; 48],
            payload_nonce,
            recovery_slot,
        };

        let key_aad = VaultFile::key_envelope_aad(VAULT_VERSION, &header);
        let wrapped = aead_encrypt(
            kek.as_bytes(),
            &header.wrap_nonce,
            vault_key.as_bytes(),
            &key_aad,
        )?;
        header.wrapped_vk.copy_from_slice(&wrapped);

        let secondary_slot = SecondaryKeySlot::random_chaff()?;
        let secondary_ciphertext = random_chaff_ciphertext(DEFAULT_CHAFF_CIPHERTEXT_BYTES)?;

        let payload = VaultPayload::new();
        let payload_ciphertext = encrypt_payload_v2_primary(
            &header.vault_id,
            header.key_generation,
            &header.payload_nonce,
            &vault_key,
            &payload,
        )?;

        let file = VaultFile {
            version: VAULT_VERSION,
            header: header.clone(),
            secondary_slot: Some(secondary_slot.clone()),
            payload_ciphertext,
            secondary_ciphertext: secondary_ciphertext.clone(),
        };

        let unlocked = Self {
            file_version: VAULT_VERSION,
            mode: VaultMode::Primary,
            header,
            secondary_slot,
            vault_key,
            payload,
            other_ciphertext: secondary_ciphertext,
            lock_warnings,
        };

        Ok((unlocked, secret_key, recovery_code, file))
    }

    /// Opens and authenticates an existing `VaultFile` (`v1` or `v2`) using the Master Password
    /// (or Duress Password on `v2`) and the 128-bit Secret Key.
    #[allow(clippy::too_many_lines)]
    pub fn open(
        vault_file: &VaultFile,
        master_password: &MasterPassword,
        secret_key: &SecretKey,
    ) -> Result<Self, VaultError> {
        if vault_file.version != VAULT_VERSION_V1 && vault_file.version != VAULT_VERSION {
            return Err(VaultError::InvalidFormat(format!(
                "unsupported vault version {}",
                vault_file.version
            )));
        }
        vault_file.header.kdf_params.validate()?;

        let mut lock_warnings = Vec::new();
        let kek = derive_kek(
            master_password,
            secret_key,
            &vault_file.header.kdf_salt,
            vault_file.header.kdf_params,
        )?;
        if let Some(w) = kek.lock_status().warning() {
            lock_warnings.push(format!("KEK memory lock warning: {w}"));
        }

        let key_aad = VaultFile::key_envelope_aad(vault_file.version, &vault_file.header);
        if let Ok(unwrapped_vk) = aead_decrypt(
            kek.as_bytes(),
            &vault_file.header.wrap_nonce,
            &vault_file.header.wrapped_vk,
            &key_aad,
        ) {
            if unwrapped_vk.len() != 32 {
                return Err(VaultError::AuthenticationFailed);
            }
            let mut vk_arr = [0u8; 32];
            vk_arr.copy_from_slice(unwrapped_vk.as_slice());
            let vault_key = VaultKey::from_bytes(&mut vk_arr);
            if let Some(w) = vault_key.lock_status().warning() {
                lock_warnings.push(format!("VaultKey memory lock warning: {w}"));
            }

            let payload = decrypt_primary_payload(vault_file, &vault_key)?;
            let (secondary_slot, other_ciphertext) = if vault_file.version == VAULT_VERSION {
                let sec = vault_file
                    .secondary_slot
                    .clone()
                    .ok_or_else(|| VaultError::InvalidFormat("missing v2 secondary slot".into()))?;
                (sec, vault_file.secondary_ciphertext.clone())
            } else {
                // Legacy v1 stays v1 until upgraded via rotate_vault_key or configure_duress_vault.
                (
                    SecondaryKeySlot::random_chaff()?,
                    random_chaff_ciphertext(DEFAULT_CHAFF_CIPHERTEXT_BYTES)?,
                )
            };

            return Ok(Self {
                file_version: vault_file.version,
                mode: VaultMode::Primary,
                header: vault_file.header.clone(),
                secondary_slot,
                vault_key,
                payload,
                other_ciphertext,
                lock_warnings,
            });
        }

        // Primary slot did not authenticate. On v2, attempt the secondary (Duress) slot.
        if vault_file.version == VAULT_VERSION {
            if let Some(ref sec_slot) = vault_file.secondary_slot {
                let sec_kek = derive_kek(
                    master_password,
                    secret_key,
                    &sec_slot.kdf_salt,
                    vault_file.header.kdf_params,
                )?;
                if let Some(w) = sec_kek.lock_status().warning() {
                    lock_warnings.push(format!("Secondary KEK memory lock warning: {w}"));
                }

                let sec_aad = VaultFile::secondary_key_envelope_aad(
                    vault_file.version,
                    &vault_file.header.vault_id,
                    vault_file.header.kdf_params,
                    sec_slot,
                );
                let unwrapped_sec_vk = aead_decrypt(
                    sec_kek.as_bytes(),
                    &sec_slot.wrap_nonce,
                    &sec_slot.wrapped_vk,
                    &sec_aad,
                )?;
                if unwrapped_sec_vk.len() != 32 {
                    return Err(VaultError::AuthenticationFailed);
                }
                let mut vk_arr = [0u8; 32];
                vk_arr.copy_from_slice(unwrapped_sec_vk.as_slice());
                let vault_key = VaultKey::from_bytes(&mut vk_arr);
                if let Some(w) = vault_key.lock_status().warning() {
                    lock_warnings.push(format!("VaultKey memory lock warning: {w}"));
                }

                let mut payload = decrypt_secondary_payload(vault_file, sec_slot, &vault_key)?;
                // Stealth invariant: Duress payload never claims a hidden vault exists.
                payload.metadata.duress_configured = false;

                return Ok(Self {
                    file_version: VAULT_VERSION,
                    mode: VaultMode::Duress,
                    header: vault_file.header.clone(),
                    secondary_slot: sec_slot.clone(),
                    vault_key,
                    payload,
                    other_ciphertext: vault_file.payload_ciphertext.clone(),
                    lock_warnings,
                });
            }
        }

        Err(VaultError::AuthenticationFailed)
    }

    /// Recovers a vault using its one-time printable `RecoveryCode`, sets a new Master Password,
    /// and permanently consumes (removes) the recovery slot so it cannot be reused.
    #[allow(clippy::too_many_lines)]
    pub fn recover_with_code(
        vault_file: &VaultFile,
        recovery_code: &RecoveryCode,
        new_master_password: &MasterPassword,
        secret_key: &SecretKey,
        new_kdf_params: KdfParams,
    ) -> Result<(Self, VaultFile), VaultError> {
        validate_master_password(new_master_password, &[])?;
        new_kdf_params.validate()?;

        let slot = vault_file
            .header
            .recovery_slot
            .as_ref()
            .ok_or(VaultError::RecoveryNotConfigured)?;

        let mut lock_warnings = Vec::new();
        let recovery_kek = derive_recovery_kek(recovery_code, &slot.salt)?;
        if let Some(w) = recovery_kek.lock_status().warning() {
            lock_warnings.push(format!("Recovery KEK memory lock warning: {w}"));
        }

        let rec_aad = VaultFile::recovery_envelope_aad(
            vault_file.version,
            &vault_file.header.vault_id,
            vault_file.header.key_generation,
            &slot.salt,
            &slot.nonce,
        );
        let unwrapped_vk = aead_decrypt(
            recovery_kek.as_bytes(),
            &slot.nonce,
            &slot.wrapped_vk,
            &rec_aad,
        )?;
        if unwrapped_vk.len() != 32 {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut vk_arr = [0u8; 32];
        vk_arr.copy_from_slice(unwrapped_vk.as_slice());
        let vault_key = VaultKey::from_bytes(&mut vk_arr);
        if let Some(w) = vault_key.lock_status().warning() {
            lock_warnings.push(format!("VaultKey memory lock warning: {w}"));
        }

        let payload = decrypt_primary_payload(vault_file, &vault_key)?;

        // Consume the one-time recovery slot and re-wrap VK under the new Master Password.
        let mut new_kdf_salt = [0u8; 32];
        fill_random(&mut new_kdf_salt)?;
        let new_wrap_nonce = generate_nonce()?;

        let new_kek = derive_kek(new_master_password, secret_key, &new_kdf_salt, new_kdf_params)?;
        if let Some(w) = new_kek.lock_status().warning() {
            lock_warnings.push(format!("KEK memory lock warning: {w}"));
        }

        let target_version = vault_file.version;
        let mut new_header = VaultHeader {
            vault_id: vault_file.header.vault_id,
            key_generation: vault_file.header.key_generation,
            kdf_params: new_kdf_params,
            kdf_salt: new_kdf_salt,
            wrap_nonce: new_wrap_nonce,
            wrapped_vk: [0u8; 48],
            payload_nonce: vault_file.header.payload_nonce,
            recovery_slot: None, // One-time recovery code permanently consumed!
        };

        let key_aad = VaultFile::key_envelope_aad(target_version, &new_header);
        let wrapped = aead_encrypt(
            new_kek.as_bytes(),
            &new_header.wrap_nonce,
            vault_key.as_bytes(),
            &key_aad,
        )?;
        new_header.wrapped_vk.copy_from_slice(&wrapped);

        let (secondary_slot, other_ciphertext, updated_file) = if target_version == VAULT_VERSION {
            let sec = vault_file
                .secondary_slot
                .clone()
                .ok_or_else(|| VaultError::InvalidFormat("missing v2 secondary slot".into()))?;
            let sec_ct = vault_file.secondary_ciphertext.clone();
            let file = VaultFile {
                version: VAULT_VERSION,
                header: new_header.clone(),
                secondary_slot: Some(sec.clone()),
                payload_ciphertext: vault_file.payload_ciphertext.clone(),
                secondary_ciphertext: sec_ct.clone(),
            };
            (sec, sec_ct, file)
        } else {
            let file = VaultFile {
                version: VAULT_VERSION_V1,
                header: new_header.clone(),
                secondary_slot: None,
                payload_ciphertext: vault_file.payload_ciphertext.clone(),
                secondary_ciphertext: Vec::new(),
            };
            (
                SecondaryKeySlot::random_chaff()?,
                random_chaff_ciphertext(DEFAULT_CHAFF_CIPHERTEXT_BYTES)?,
                file,
            )
        };

        Ok((
            Self {
                file_version: target_version,
                mode: VaultMode::Primary,
                header: new_header,
                secondary_slot,
                vault_key,
                payload,
                other_ciphertext,
                lock_warnings,
            },
            updated_file,
        ))
    }

    /// Changes the Primary Master Password WITHOUT re-encrypting the vault payload entries.
    ///
    /// Derives a fresh KEK with a new salt and re-wraps the existing Vault Key under a fresh
    /// 192-bit wrap nonce, preserving `payload_ciphertext` (and any secondary slot/chaff) verbatim.
    pub fn change_master_password(
        vault_file: &VaultFile,
        current_password: &MasterPassword,
        new_password: &MasterPassword,
        secret_key: &SecretKey,
        new_kdf_params: KdfParams,
    ) -> Result<VaultFile, VaultError> {
        validate_master_password(new_password, &[])?;
        new_kdf_params.validate()?;

        // Authenticate existing Primary credentials and unwrap VK (without re-encrypting payload).
        let old_kek = derive_kek(
            current_password,
            secret_key,
            &vault_file.header.kdf_salt,
            vault_file.header.kdf_params,
        )?;
        let old_key_aad = VaultFile::key_envelope_aad(vault_file.version, &vault_file.header);
        let unwrapped_vk = aead_decrypt(
            old_kek.as_bytes(),
            &vault_file.header.wrap_nonce,
            &vault_file.header.wrapped_vk,
            &old_key_aad,
        )?;
        if unwrapped_vk.len() != 32 {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut vk_arr = [0u8; 32];
        vk_arr.copy_from_slice(unwrapped_vk.as_slice());
        let vault_key = VaultKey::from_bytes(&mut vk_arr);

        let mut new_kdf_salt = [0u8; 32];
        fill_random(&mut new_kdf_salt)?;
        let new_wrap_nonce = generate_nonce()?;
        let new_kek = derive_kek(new_password, secret_key, &new_kdf_salt, new_kdf_params)?;

        let version = vault_file.version;
        let mut new_header = VaultHeader {
            vault_id: vault_file.header.vault_id,
            key_generation: vault_file.header.key_generation,
            kdf_params: new_kdf_params,
            kdf_salt: new_kdf_salt,
            wrap_nonce: new_wrap_nonce,
            wrapped_vk: [0u8; 48],
            payload_nonce: vault_file.header.payload_nonce,
            recovery_slot: vault_file.header.recovery_slot.clone(),
        };

        let new_key_aad = VaultFile::key_envelope_aad(version, &new_header);
        let wrapped = aead_encrypt(
            new_kek.as_bytes(),
            &new_header.wrap_nonce,
            vault_key.as_bytes(),
            &new_key_aad,
        )?;
        new_header.wrapped_vk.copy_from_slice(&wrapped);

        Ok(VaultFile {
            version,
            header: new_header,
            secondary_slot: vault_file.secondary_slot.clone(),
            // Payload ciphertext is intentionally preserved verbatim (no re-encryption of entries).
            payload_ciphertext: vault_file.payload_ciphertext.clone(),
            secondary_ciphertext: vault_file.secondary_ciphertext.clone(),
        })
    }

    /// Rotates the 256-bit Primary Vault Key (`VK`), increments `key_generation`, generates fresh
    /// nonces, re-encrypts the Primary payload (upgrading `v1` vaults cleanly to `v2`), and
    /// optionally issues a fresh recovery code. Preserves any secondary (Duress) slot untouched.
    pub fn rotate_vault_key(
        &mut self,
        master_password: &MasterPassword,
        secret_key: &SecretKey,
        regenerate_recovery: bool,
    ) -> Result<(VaultFile, Option<RecoveryCode>), VaultError> {
        if self.mode != VaultMode::Primary {
            return Err(VaultError::OperationNotPermitted);
        }

        let new_vk = VaultKey::generate()?;
        if let Some(w) = new_vk.lock_status().warning() {
            self.lock_warnings
                .push(format!("VaultKey memory lock warning: {w}"));
        }

        let new_generation = self.header.key_generation.saturating_add(1);
        let mut new_kdf_salt = [0u8; 32];
        fill_random(&mut new_kdf_salt)?;
        let new_wrap_nonce = generate_nonce()?;
        let new_payload_nonce = generate_nonce()?;

        let (recovery_code, recovery_slot) = if regenerate_recovery {
            let code = RecoveryCode::generate()?;
            let slot = wrap_vk_for_recovery(
                VAULT_VERSION,
                self.header.vault_id,
                new_generation,
                &new_vk,
                &code,
            )?;
            (Some(code), Some(slot))
        } else {
            (None, None)
        };

        let kek = derive_kek(
            master_password,
            secret_key,
            &new_kdf_salt,
            self.header.kdf_params,
        )?;

        let mut new_header = VaultHeader {
            vault_id: self.header.vault_id,
            key_generation: new_generation,
            kdf_params: self.header.kdf_params,
            kdf_salt: new_kdf_salt,
            wrap_nonce: new_wrap_nonce,
            wrapped_vk: [0u8; 48],
            payload_nonce: new_payload_nonce,
            recovery_slot,
        };

        let key_aad = VaultFile::key_envelope_aad(VAULT_VERSION, &new_header);
        let wrapped = aead_encrypt(
            kek.as_bytes(),
            &new_header.wrap_nonce,
            new_vk.as_bytes(),
            &key_aad,
        )?;
        new_header.wrapped_vk.copy_from_slice(&wrapped);

        self.payload.updated_at = current_unix_timestamp();
        let payload_ciphertext = encrypt_payload_v2_primary(
            &new_header.vault_id,
            new_header.key_generation,
            &new_header.payload_nonce,
            &new_vk,
            &self.payload,
        )?;

        self.file_version = VAULT_VERSION;
        self.header = new_header.clone();
        self.vault_key = new_vk;

        Ok((
            VaultFile {
                version: VAULT_VERSION,
                header: new_header,
                secondary_slot: Some(self.secondary_slot.clone()),
                payload_ciphertext,
                secondary_ciphertext: self.other_ciphertext.clone(),
            },
            recovery_code,
        ))
    }

    /// Configures or updates the secondary Duress (Tarn-Tresor) vault slot using an independent
    /// 256-bit `VaultKey` wrapped under `duress_password + secret_key`.
    ///
    /// Authenticates `current_master_password` first, upgrades legacy `v1` vaults atomically to
    /// `v2` (re-wrapping the Primary `VaultKey` under `v2` AAD), and rejects a `duress_password`
    /// that matches the Primary Master Password.
    pub fn configure_duress_vault(
        &mut self,
        current_master_password: &MasterPassword,
        duress_password: &MasterPassword,
        secret_key: &SecretKey,
        decoy_entries: Vec<VaultEntry>,
    ) -> Result<VaultFile, VaultError> {
        if self.mode != VaultMode::Primary {
            return Err(VaultError::OperationNotPermitted);
        }
        validate_master_password(duress_password, &[])?;

        // 1. Verify current_master_password matches the Primary slot.
        let cur_kek = derive_kek(
            current_master_password,
            secret_key,
            &self.header.kdf_salt,
            self.header.kdf_params,
        )?;
        let cur_aad = VaultFile::key_envelope_aad(self.file_version, &self.header);
        aead_decrypt(
            cur_kek.as_bytes(),
            &self.header.wrap_nonce,
            &self.header.wrapped_vk,
            &cur_aad,
        )?;

        // 2. Reject collision with the Primary Master Password.
        if crate::crypto::ct_eq_bytes(
            current_master_password.expose().as_bytes(),
            duress_password.expose().as_bytes(),
        ) {
            return Err(VaultError::WeakMasterPassword(
                "Tarn-Passwort darf nicht mit dem Master-Passwort identisch sein".to_owned(),
            ));
        }

        // 3. If this vault is legacy v1, re-wrap the Primary VaultKey under v2 AAD cleanly.
        if self.file_version == VAULT_VERSION_V1 {
            let mut new_salt = [0u8; 32];
            fill_random(&mut new_salt)?;
            let new_wrap_nonce = generate_nonce()?;
            let v2_kek = derive_kek(
                current_master_password,
                secret_key,
                &new_salt,
                self.header.kdf_params,
            )?;
            self.header.kdf_salt = new_salt;
            self.header.wrap_nonce = new_wrap_nonce;
            // v1 recovery slots authenticated version=1; clear so no stale recovery slot remains.
            self.header.recovery_slot = None;
            let v2_aad = VaultFile::key_envelope_aad(VAULT_VERSION, &self.header);
            let wrapped = aead_encrypt(
                v2_kek.as_bytes(),
                &self.header.wrap_nonce,
                self.vault_key.as_bytes(),
                &v2_aad,
            )?;
            self.header.wrapped_vk.copy_from_slice(&wrapped);
            self.file_version = VAULT_VERSION;
        }

        let duress_vk = VaultKey::generate()?;
        let mut sec_salt = [0u8; 32];
        fill_random(&mut sec_salt)?;
        let sec_wrap_nonce = generate_nonce()?;
        let sec_payload_nonce = generate_nonce()?;

        let sec_kek = derive_kek(
            duress_password,
            secret_key,
            &sec_salt,
            self.header.kdf_params,
        )?;

        let mut sec_slot = SecondaryKeySlot {
            kdf_salt: sec_salt,
            wrap_nonce: sec_wrap_nonce,
            wrapped_vk: [0u8; 48],
            payload_nonce: sec_payload_nonce,
        };
        let sec_aad = VaultFile::secondary_key_envelope_aad(
            VAULT_VERSION,
            &self.header.vault_id,
            self.header.kdf_params,
            &sec_slot,
        );
        let wrapped = aead_encrypt(
            sec_kek.as_bytes(),
            &sec_slot.wrap_nonce,
            duress_vk.as_bytes(),
            &sec_aad,
        )?;
        sec_slot.wrapped_vk.copy_from_slice(&wrapped);

        let mut duress_payload = VaultPayload::new();
        duress_payload.metadata.auto_lock_secs = self.payload.metadata.auto_lock_secs;
        duress_payload.metadata.privacy_shield = self.payload.metadata.privacy_shield;
        duress_payload.metadata.dead_mans_switch = self.payload.metadata.dead_mans_switch;
        duress_payload.metadata.duress_configured = false; // Stealth invariant!
        for entry in decoy_entries {
            duress_payload.add_entry(entry)?;
        }

        let sec_ciphertext = encrypt_payload_v2_secondary(
            &self.header.vault_id,
            &sec_slot.payload_nonce,
            &duress_vk,
            &duress_payload,
        )?;

        self.secondary_slot = sec_slot;
        self.other_ciphertext = sec_ciphertext;
        self.payload.metadata.duress_configured = true;
        self.seal()
    }

    /// Permanently removes the secondary Duress vault by replacing both `secondary_slot` and
    /// `secondary_ciphertext` with indistinguishable CSPRNG chaff.
    pub fn remove_duress_vault(&mut self) -> Result<VaultFile, VaultError> {
        if self.mode != VaultMode::Primary {
            return Err(VaultError::OperationNotPermitted);
        }
        self.secondary_slot = SecondaryKeySlot::random_chaff()?;
        self.other_ciphertext = random_chaff_ciphertext(DEFAULT_CHAFF_CIPHERTEXT_BYTES)?;
        self.payload.metadata.duress_configured = false;
        self.seal()
    }

    /// Re-encrypts the active payload under the active `VaultKey` using a brand-new 192-bit
    /// random `payload_nonce`, returning a `VaultFile` ready for atomic persistence.
    ///
    /// - Legacy `v1` vaults preserve `v1` framing (since `wrapped_vk` authenticates `version=1`).
    /// - `v2` Primary mode preserves `secondary_slot` and `secondary_ciphertext` verbatim.
    /// - `v2` Duress mode preserves `header` and `payload_ciphertext` (real vault) verbatim.
    pub fn seal(&mut self) -> Result<VaultFile, VaultError> {
        let fresh_payload_nonce = generate_nonce()?;
        self.payload.updated_at = current_unix_timestamp();

        if self.file_version == VAULT_VERSION_V1 {
            let v1_payload = VaultPayloadV1::from_payload(&self.payload);
            let plaintext = Zeroizing::new(
                postcard::to_allocvec(&v1_payload).map_err(|_| VaultError::SerializationFailed)?,
            );
            let aad = VaultFile::payload_envelope_aad(
                VAULT_VERSION_V1,
                &self.header.vault_id,
                self.header.key_generation,
                &fresh_payload_nonce,
            );
            let payload_ciphertext = aead_encrypt(
                self.vault_key.as_bytes(),
                &fresh_payload_nonce,
                plaintext.as_slice(),
                &aad,
            )?;
            self.header.payload_nonce = fresh_payload_nonce;
            return Ok(VaultFile {
                version: VAULT_VERSION_V1,
                header: self.header.clone(),
                secondary_slot: None,
                payload_ciphertext,
                secondary_ciphertext: Vec::new(),
            });
        }

        match self.mode {
            VaultMode::Primary => {
                let payload_ciphertext = encrypt_payload_v2_primary(
                    &self.header.vault_id,
                    self.header.key_generation,
                    &fresh_payload_nonce,
                    &self.vault_key,
                    &self.payload,
                )?;
                self.header.payload_nonce = fresh_payload_nonce;

                Ok(VaultFile {
                    version: VAULT_VERSION,
                    header: self.header.clone(),
                    secondary_slot: Some(self.secondary_slot.clone()),
                    payload_ciphertext,
                    secondary_ciphertext: self.other_ciphertext.clone(),
                })
            }
            VaultMode::Duress => {
                self.payload.metadata.duress_configured = false;
                let secondary_ciphertext = encrypt_payload_v2_secondary(
                    &self.header.vault_id,
                    &fresh_payload_nonce,
                    &self.vault_key,
                    &self.payload,
                )?;
                self.secondary_slot.payload_nonce = fresh_payload_nonce;

                Ok(VaultFile {
                    version: VAULT_VERSION,
                    header: self.header.clone(),
                    secondary_slot: Some(self.secondary_slot.clone()),
                    payload_ciphertext: self.other_ciphertext.clone(),
                    secondary_ciphertext,
                })
            }
        }
    }

    /// Exports the current payload as an independent encrypted `VaultFile` protected by a
    /// dedicated export master password and newly generated export `SecretKey`.
    pub fn export_encrypted(
        &self,
        export_password: &MasterPassword,
        kdf_params: KdfParams,
    ) -> Result<(VaultFile, SecretKey), VaultError> {
        let (mut export_vault, export_secret_key, _recovery, _initial_file) =
            Self::create(export_password, kdf_params, false)?;
        export_vault.payload = self.payload.clone();
        export_vault.payload.metadata.duress_configured = false;
        let file = export_vault.seal()?;
        Ok((file, export_secret_key))
    }

    /// Imports entries from an encrypted export `VaultFile`, merging them into this vault.
    pub fn import_encrypted(
        &mut self,
        export_file: &VaultFile,
        export_password: &MasterPassword,
        export_secret_key: &SecretKey,
    ) -> Result<usize, VaultError> {
        let imported = Self::open(export_file, export_password, export_secret_key)?;
        let mut added = 0usize;
        for entry in &imported.payload.entries {
            self.payload.add_entry(entry.clone())?;
            added += 1;
        }
        Ok(added)
    }

    /// Returns whether the vault is currently open in `Primary` or `Duress` mode.
    pub fn mode(&self) -> VaultMode {
        self.mode
    }

    /// Convenience check returning `true` when unlocked with the Duress (Tarn-Tresor) password.
    pub fn is_duress_mode(&self) -> bool {
        self.mode == VaultMode::Duress
    }

    /// Immutable reference to the vault header.
    pub fn header(&self) -> &VaultHeader {
        &self.header
    }

    /// Reference to the active 256-bit vault key (used to derive HKDF subkeys for the Document Safe).
    pub fn vault_key(&self) -> &VaultKey {
        &self.vault_key
    }

    /// Immutable reference to the decrypted payload.
    pub fn payload(&self) -> &VaultPayload {
        &self.payload
    }

    /// Mutable reference to the decrypted payload.
    pub fn payload_mut(&mut self) -> &mut VaultPayload {
        &mut self.payload
    }

    /// Returns any non-fatal memory-locking warnings recorded during key operations.
    pub fn lock_warnings(&self) -> &[String] {
        &self.lock_warnings
    }
}

fn wrap_vk_for_recovery(
    version: u16,
    vault_id: [u8; 16],
    key_generation: u64,
    vault_key: &VaultKey,
    recovery_code: &RecoveryCode,
) -> Result<RecoverySlot, VaultError> {
    let mut salt = [0u8; 32];
    fill_random(&mut salt)?;
    let nonce = generate_nonce()?;
    let recovery_kek = derive_recovery_kek(recovery_code, &salt)?;
    let aad = VaultFile::recovery_envelope_aad(version, &vault_id, key_generation, &salt, &nonce);
    let wrapped = aead_encrypt(recovery_kek.as_bytes(), &nonce, vault_key.as_bytes(), &aad)?;
    let mut wrapped_vk = [0u8; 48];
    wrapped_vk.copy_from_slice(&wrapped);
    Ok(RecoverySlot {
        salt,
        nonce,
        wrapped_vk,
    })
}

fn encode_padded_payload_v2(payload: &VaultPayload) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    payload.validate()?;
    let raw = Zeroizing::new(
        postcard::to_allocvec(payload).map_err(|_| VaultError::SerializationFailed)?,
    );
    let raw_len = u32::try_from(raw.len())
        .map_err(|_| VaultError::SizeLimitExceeded("serialized payload overflow".to_owned()))?;
    let unpadded_len = 4usize
        .checked_add(raw.len())
        .ok_or_else(|| VaultError::SizeLimitExceeded("padded payload overflow".to_owned()))?;
    let padded_len = unpadded_len
        .div_ceil(PAYLOAD_BUCKET_BYTES)
        .max(1)
        .checked_mul(PAYLOAD_BUCKET_BYTES)
        .ok_or_else(|| VaultError::SizeLimitExceeded("bucket alignment overflow".to_owned()))?;

    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    padded[..4].copy_from_slice(&raw_len.to_le_bytes());
    padded[4..4 + raw.len()].copy_from_slice(raw.as_slice());
    let pad_start = 4 + raw.len();
    if pad_start < padded_len {
        fill_random(&mut padded[pad_start..])?;
    }
    Ok(padded)
}

fn decode_padded_payload_v2(plaintext: &[u8]) -> Result<VaultPayload, VaultError> {
    if plaintext.len() < 4 {
        return Err(VaultError::DeserializationFailed);
    }
    let raw_len = u32::from_le_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]])
        as usize;
    let payload_end = 4usize
        .checked_add(raw_len)
        .ok_or(VaultError::DeserializationFailed)?;
    if payload_end > plaintext.len() {
        return Err(VaultError::DeserializationFailed);
    }
    let (payload, trailing): (VaultPayload, &[u8]) =
        postcard::take_from_bytes(&plaintext[4..payload_end])
            .map_err(|_| VaultError::DeserializationFailed)?;
    if !trailing.is_empty() {
        return Err(VaultError::DeserializationFailed);
    }
    payload.validate()?;
    Ok(payload)
}

fn encrypt_payload_v2_primary(
    vault_id: &[u8; 16],
    key_generation: u64,
    payload_nonce: &[u8; 24],
    vault_key: &VaultKey,
    payload: &VaultPayload,
) -> Result<Vec<u8>, VaultError> {
    let padded = encode_padded_payload_v2(payload)?;
    let aad =
        VaultFile::payload_envelope_aad(VAULT_VERSION, vault_id, key_generation, payload_nonce);
    aead_encrypt(vault_key.as_bytes(), payload_nonce, padded.as_slice(), &aad)
}

fn encrypt_payload_v2_secondary(
    vault_id: &[u8; 16],
    payload_nonce: &[u8; 24],
    vault_key: &VaultKey,
    payload: &VaultPayload,
) -> Result<Vec<u8>, VaultError> {
    let padded = encode_padded_payload_v2(payload)?;
    let aad = VaultFile::secondary_payload_envelope_aad(VAULT_VERSION, vault_id, payload_nonce);
    aead_encrypt(vault_key.as_bytes(), payload_nonce, padded.as_slice(), &aad)
}

fn decrypt_primary_payload(
    vault_file: &VaultFile,
    vault_key: &VaultKey,
) -> Result<VaultPayload, VaultError> {
    let aad = VaultFile::payload_envelope_aad(
        vault_file.version,
        &vault_file.header.vault_id,
        vault_file.header.key_generation,
        &vault_file.header.payload_nonce,
    );
    let plaintext = aead_decrypt(
        vault_key.as_bytes(),
        &vault_file.header.payload_nonce,
        &vault_file.payload_ciphertext,
        &aad,
    )?;

    match vault_file.version {
        VAULT_VERSION_V1 => {
            let (v1, trailing): (VaultPayloadV1, &[u8]) =
                postcard::take_from_bytes(plaintext.as_slice())
                    .map_err(|_| VaultError::DeserializationFailed)?;
            if !trailing.is_empty() {
                return Err(VaultError::DeserializationFailed);
            }
            let payload: VaultPayload = v1.into();
            payload.validate()?;
            Ok(payload)
        }
        VAULT_VERSION => decode_padded_payload_v2(plaintext.as_slice()),
        _ => Err(VaultError::InvalidFormat(format!(
            "unsupported vault version {}",
            vault_file.version
        ))),
    }
}

fn decrypt_secondary_payload(
    vault_file: &VaultFile,
    sec_slot: &SecondaryKeySlot,
    vault_key: &VaultKey,
) -> Result<VaultPayload, VaultError> {
    let aad = VaultFile::secondary_payload_envelope_aad(
        vault_file.version,
        &vault_file.header.vault_id,
        &sec_slot.payload_nonce,
    );
    let plaintext = aead_decrypt(
        vault_key.as_bytes(),
        &sec_slot.payload_nonce,
        &vault_file.secondary_ciphertext,
        &aad,
    )?;
    decode_padded_payload_v2(plaintext.as_slice())
}
