use zeroize::Zeroizing;

use crate::crypto::{
    aead_decrypt, aead_encrypt, derive_kek, derive_recovery_kek, generate_nonce,
    validate_master_password, KdfParams,
};
use crate::error::VaultError;
use crate::format::{RecoverySlot, VaultFile, VaultHeader, VAULT_VERSION};
use crate::model::{current_unix_timestamp, VaultPayload};
use crate::secrets::{fill_random, MasterPassword, RecoveryCode, SecretKey, VaultKey};

/// An unlocked vault held in memory.
///
/// The `vault_key` resides in OS-locked memory (`VirtualLock` / `mlock`) and is deterministically
/// zeroized together with the decrypted `payload` upon drop (Lock / Auto-Lock / Exit).
pub struct UnlockedVault {
    header: VaultHeader,
    vault_key: VaultKey,
    payload: VaultPayload,
    lock_warnings: Vec<String>,
}

impl UnlockedVault {
    /// Creates a brand-new encrypted vault with a freshly generated 128-bit `SecretKey`,
    /// 256-bit `VaultKey`, and optional one-time printable `RecoveryCode`.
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
            let slot = wrap_vk_for_recovery(vault_id, key_generation, &vault_key, &code)?;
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
        let wrapped = aead_encrypt(kek.as_bytes(), &header.wrap_nonce, vault_key.as_bytes(), &key_aad)?;
        header.wrapped_vk.copy_from_slice(&wrapped);

        let payload = VaultPayload::new();
        let payload_ciphertext = encrypt_payload(
            VAULT_VERSION,
            &header.vault_id,
            header.key_generation,
            &header.payload_nonce,
            &vault_key,
            &payload,
        )?;

        let file = VaultFile {
            version: VAULT_VERSION,
            header: header.clone(),
            payload_ciphertext,
        };

        let unlocked = Self {
            header,
            vault_key,
            payload,
            lock_warnings,
        };

        Ok((unlocked, secret_key, recovery_code, file))
    }

    /// Opens and authenticates an existing `VaultFile` using the Master Password and Secret Key.
    pub fn open(
        vault_file: &VaultFile,
        master_password: &MasterPassword,
        secret_key: &SecretKey,
    ) -> Result<Self, VaultError> {
        if vault_file.version != VAULT_VERSION {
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
        let unwrapped_vk = aead_decrypt(
            kek.as_bytes(),
            &vault_file.header.wrap_nonce,
            &vault_file.header.wrapped_vk,
            &key_aad,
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

        let payload = decrypt_payload(vault_file, &vault_key)?;

        Ok(Self {
            header: vault_file.header.clone(),
            vault_key,
            payload,
            lock_warnings,
        })
    }

    /// Recovers a vault using its one-time printable `RecoveryCode`, sets a new Master Password,
    /// and permanently consumes (removes) the recovery slot so it cannot be reused.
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

        let payload = decrypt_payload(vault_file, &vault_key)?;

        // Consume the one-time recovery slot and re-wrap VK under the new Master Password.
        let mut new_kdf_salt = [0u8; 32];
        fill_random(&mut new_kdf_salt)?;
        let new_wrap_nonce = generate_nonce()?;

        let new_kek = derive_kek(new_master_password, secret_key, &new_kdf_salt, new_kdf_params)?;
        if let Some(w) = new_kek.lock_status().warning() {
            lock_warnings.push(format!("KEK memory lock warning: {w}"));
        }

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

        let key_aad = VaultFile::key_envelope_aad(VAULT_VERSION, &new_header);
        let wrapped = aead_encrypt(
            new_kek.as_bytes(),
            &new_header.wrap_nonce,
            vault_key.as_bytes(),
            &key_aad,
        )?;
        new_header.wrapped_vk.copy_from_slice(&wrapped);

        let updated_file = VaultFile {
            version: VAULT_VERSION,
            header: new_header.clone(),
            payload_ciphertext: vault_file.payload_ciphertext.clone(),
        };

        Ok((
            Self {
                header: new_header,
                vault_key,
                payload,
                lock_warnings,
            },
            updated_file,
        ))
    }

    /// Changes the Master Password WITHOUT re-encrypting the vault payload entries.
    ///
    /// Derives a fresh KEK with a new salt and re-wraps the existing Vault Key under a fresh
    /// 192-bit wrap nonce, returning an updated `VaultFile` that preserves `payload_ciphertext`
    /// verbatim.
    pub fn change_master_password(
        vault_file: &VaultFile,
        current_password: &MasterPassword,
        new_password: &MasterPassword,
        secret_key: &SecretKey,
        new_kdf_params: KdfParams,
    ) -> Result<VaultFile, VaultError> {
        validate_master_password(new_password, &[])?;
        new_kdf_params.validate()?;

        // Authenticate existing credentials and unwrap VK (without decrypting/re-encrypting payload).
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

        let new_key_aad = VaultFile::key_envelope_aad(VAULT_VERSION, &new_header);
        let wrapped = aead_encrypt(
            new_kek.as_bytes(),
            &new_header.wrap_nonce,
            vault_key.as_bytes(),
            &new_key_aad,
        )?;
        new_header.wrapped_vk.copy_from_slice(&wrapped);

        Ok(VaultFile {
            version: VAULT_VERSION,
            header: new_header,
            // Payload ciphertext is intentionally preserved verbatim (no re-encryption of entries).
            payload_ciphertext: vault_file.payload_ciphertext.clone(),
        })
    }

    /// Rotates the 256-bit Vault Key (`VK`), increments `key_generation`, generates fresh nonces,
    /// re-encrypts the entire payload, and optionally issues a fresh one-time recovery code.
    pub fn rotate_vault_key(
        &mut self,
        master_password: &MasterPassword,
        secret_key: &SecretKey,
        regenerate_recovery: bool,
    ) -> Result<(VaultFile, Option<RecoveryCode>), VaultError> {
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
            let slot = wrap_vk_for_recovery(self.header.vault_id, new_generation, &new_vk, &code)?;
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
        let payload_ciphertext = encrypt_payload(
            VAULT_VERSION,
            &new_header.vault_id,
            new_header.key_generation,
            &new_header.payload_nonce,
            &new_vk,
            &self.payload,
        )?;

        self.header = new_header.clone();
        self.vault_key = new_vk;

        Ok((
            VaultFile {
                version: VAULT_VERSION,
                header: new_header,
                payload_ciphertext,
            },
            recovery_code,
        ))
    }

    /// Re-encrypts the current payload under the active `VaultKey` using a brand-new 192-bit
    /// random `payload_nonce`, returning a complete `VaultFile` ready for atomic persistence.
    pub fn seal(&mut self) -> Result<VaultFile, VaultError> {
        let fresh_payload_nonce = generate_nonce()?;
        self.payload.updated_at = current_unix_timestamp();

        let payload_ciphertext = encrypt_payload(
            VAULT_VERSION,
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
            payload_ciphertext,
        })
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

    /// Immutable reference to the vault header.
    pub fn header(&self) -> &VaultHeader {
        &self.header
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
    vault_id: [u8; 16],
    key_generation: u64,
    vault_key: &VaultKey,
    recovery_code: &RecoveryCode,
) -> Result<RecoverySlot, VaultError> {
    let mut salt = [0u8; 32];
    fill_random(&mut salt)?;
    let nonce = generate_nonce()?;
    let recovery_kek = derive_recovery_kek(recovery_code, &salt)?;
    let aad = VaultFile::recovery_envelope_aad(
        VAULT_VERSION,
        &vault_id,
        key_generation,
        &salt,
        &nonce,
    );
    let wrapped = aead_encrypt(recovery_kek.as_bytes(), &nonce, vault_key.as_bytes(), &aad)?;
    let mut wrapped_vk = [0u8; 48];
    wrapped_vk.copy_from_slice(&wrapped);
    Ok(RecoverySlot {
        salt,
        nonce,
        wrapped_vk,
    })
}

fn encrypt_payload(
    version: u16,
    vault_id: &[u8; 16],
    key_generation: u64,
    payload_nonce: &[u8; 24],
    vault_key: &VaultKey,
    payload: &VaultPayload,
) -> Result<Vec<u8>, VaultError> {
    payload.validate()?;
    let plaintext = Zeroizing::new(
        postcard::to_allocvec(payload).map_err(|_| VaultError::SerializationFailed)?,
    );
    let aad = VaultFile::payload_envelope_aad(version, vault_id, key_generation, payload_nonce);
    aead_encrypt(vault_key.as_bytes(), payload_nonce, plaintext.as_slice(), &aad)
}

fn decrypt_payload(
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
    let (payload, trailing): (VaultPayload, &[u8]) =
        postcard::take_from_bytes(plaintext.as_slice())
            .map_err(|_| VaultError::DeserializationFailed)?;
    if !trailing.is_empty() {
        return Err(VaultError::DeserializationFailed);
    }
    payload.validate()?;
    Ok(payload)
}
