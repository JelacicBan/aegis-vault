use thiserror::Error;

/// Operating-system security error. Never embeds secret material.
#[derive(Debug, Error)]
pub enum OsError {
    #[error("failed to lock sensitive memory pages: {0}")]
    MemoryLockFailed(String),

    #[error("failed to disable core/crash dumps: {0}")]
    CoreDumpHardeningFailed(String),

    #[error("failed to enforce owner-only file permissions: {0}")]
    PermissionFailed(String),

    #[error("clipboard operation failed: {0}")]
    ClipboardFailed(String),

    #[error("auto-type failed: {0}")]
    AutoTypeFailed(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
