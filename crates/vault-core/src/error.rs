use thiserror::Error;

/// Domain errors for `vault-core`.
///
/// SECURITY INVARIANT: Error variants and messages must NEVER include passwords, keys,
/// TOTP secrets, decrypted field values, or raw key material.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("cryptographic random number generation failed")]
    RngFailed,

    #[error("master password is too weak: {0}")]
    WeakMasterPassword(String),

    #[error("invalid or unsupported KDF parameters: {0}")]
    InvalidKdfParams(String),

    #[error("key derivation failed")]
    KdfFailed,

    #[error("authentication failed (wrong credentials or corrupted/tampered vault)")]
    AuthenticationFailed,

    #[error("invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("vault size limit exceeded: {0}")]
    SizeLimitExceeded(String),

    #[error("invalid secret key format")]
    InvalidSecretKey,

    #[error("invalid recovery code format")]
    InvalidRecoveryCode,

    #[error("recovery code is not configured for this vault")]
    RecoveryNotConfigured,

    #[error("serialization error")]
    SerializationFailed,

    #[error("deserialization error")]
    DeserializationFailed,

    #[error("invalid generator configuration: {0}")]
    InvalidGeneratorOptions(String),

    #[error("invalid TOTP secret or generation error: {0}")]
    TotpError(String),

    #[error("entry not found")]
    EntryNotFound,

    #[error("import error: {0}")]
    ImportError(String),

    #[error("too many failed unlock attempts; wait {wait_secs}s before retrying")]
    RateLimited { wait_secs: u64 },

    #[error("USB hardware key error: {0}")]
    UsbKeyError(String),

    #[error("operation not permitted in current vault mode")]
    OperationNotPermitted,

    #[error("invalid or forged license key: {0}")]
    InvalidLicense(String),

    #[error("OS security error: {0}")]
    Os(#[from] vault_os::OsError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
