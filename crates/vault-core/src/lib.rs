//! Core cryptography, binary vault format, data model, password generator, TOTP, audit,
//! import/export, and atomic persistence for Aegis Vault.
//!
//! `unsafe` code is strictly forbidden throughout this crate.

#![forbid(unsafe_code)]
#![deny(warnings)]

pub mod audit;
pub mod crypto;
pub mod error;
pub mod format;
pub mod generator;
pub mod import_export;
pub mod license;
pub mod model;
pub mod secrets;
pub mod storage;
pub mod totp;
pub mod usb_key;
pub mod vault;

pub use audit::{audit_vault, hibp_sha1_prefix_suffix, AuditReport, DuplicateGroup, OldEntryFinding, WeakEntryFinding};
pub use crypto::{
    aead_decrypt, aead_encrypt, ct_eq_bytes, derive_argon2id, derive_kek, derive_recovery_kek,
    generate_nonce, validate_master_password, KdfParams, MAX_ITERATIONS, MAX_MEMORY_KIB,
    MAX_PARALLELISM, MIN_ITERATIONS, MIN_MEMORY_KIB, MIN_PARALLELISM, MIN_PASSWORD_LENGTH,
    MIN_ZXCVBN_SCORE,
};
pub use error::VaultError;
pub use format::{
    random_chaff_ciphertext, RecoverySlot, SecondaryKeySlot, VaultFile, VaultHeader,
    DEFAULT_CHAFF_CIPHERTEXT_BYTES, MAX_HEADER_BYTES, MAX_PAYLOAD_BYTES, MIN_CIPHERTEXT_BYTES,
    PAYLOAD_BUCKET_BYTES, VAULT_MAGIC, VAULT_VERSION, VAULT_VERSION_V1,
};
pub use generator::{generate_diceware_passphrase, generate_password, GeneratorOptions};
pub use import_export::{import_csv, CsvImportFormat, PlaintextExportEntry};
pub use license::{
    active_license_pubkey, current_license_day, license_path_for, load_license_file,
    parse_pubkey_hex, remove_license_file, save_license_file, sign_license_key, verify_license_key,
    LicenseInfo, LicenseTier, LICENSE_FILE_NAME,
};
pub use model::{
    PasswordHistoryEntry, VaultEntry, VaultMetadata, VaultPayload, DEFAULT_AUTO_LOCK_SECS,
    MAX_ENTRIES,
};
pub use secrets::{fill_random, KeyEncryptionKey, MasterPassword, RecoveryCode, SecretKey, VaultKey};
pub use storage::{
    load_secret_key_file, load_vault_file, lockstate_path_for, save_secret_key_file,
    save_vault_atomic, BruteForceGuard,
};
pub use totp::{generate_totp_code, validate_totp_secret};
pub use usb_key::{
    create_portable_usb, detect_portable_mode, is_usb_key_still_present, load_usb_binding,
    read_usb_key_file, remove_usb_binding, save_usb_binding, scan_for_matching_usb_key,
    usb_binding_path_for, vault_id_to_hex, write_usb_key, DetectedUsbKey, PortablePaths,
    UsbBindingConfig, UsbKeyRole, PORTABLE_DIR_NAME, PORTABLE_MARKER_NAME, USB_KEY_DIR_NAME,
    USB_KEY_FILE_NAME,
};
pub use vault::{UnlockedVault, VaultMode};
