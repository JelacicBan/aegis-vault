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
pub mod model;
pub mod secrets;
pub mod storage;
pub mod totp;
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
    RecoverySlot, VaultFile, VaultHeader, MAX_HEADER_BYTES, MAX_PAYLOAD_BYTES,
    MIN_CIPHERTEXT_BYTES, VAULT_MAGIC, VAULT_VERSION,
};
pub use generator::{generate_diceware_passphrase, generate_password, GeneratorOptions};
pub use import_export::{import_csv, CsvImportFormat, PlaintextExportEntry};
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
pub use vault::UnlockedVault;
