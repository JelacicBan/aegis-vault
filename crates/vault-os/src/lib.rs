//! Platform-specific OS security primitives for Aegis Vault.
//!
//! This crate is the ONLY crate in the workspace permitted to contain `unsafe` code.
//! Every `unsafe` block must document its safety invariants with a `// SAFETY:` comment.

#![deny(warnings)]

pub mod autotype;
pub mod clipboard;
pub mod error;
pub mod fs;
pub mod hardening;
pub mod memory;
pub mod usb;

pub use autotype::auto_type_credentials;
pub use clipboard::{clear_clipboard, ClipboardGuard, DEFAULT_CLIPBOARD_CLEAR_SECS};
pub use error::OsError;
pub use fs::{
    atomic_replace, create_private_file, secure_delete_file, set_owner_only_permissions,
};
pub use hardening::{disable_core_dumps, install_secure_panic_hook};
pub use memory::{LockedArray, MemoryLockStatus};
pub use usb::{
    list_candidate_key_roots, list_removable_drives, volume_supports_acls, RemovableDrive,
};
