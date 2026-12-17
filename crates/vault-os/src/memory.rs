use zeroize::Zeroize;

/// Reports whether OS-level page locking (`VirtualLock` / `mlock`) succeeded.
///
/// Failures are explicitly surfaced rather than silently ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryLockStatus {
    /// Memory pages are pinned in RAM and excluded from swap/pagefile.
    Locked,
    /// OS refused to lock the pages (for example, low `RLIMIT_MEMLOCK` or working-set quota).
    Failed(String),
}

impl MemoryLockStatus {
    pub fn is_locked(&self) -> bool {
        matches!(self, Self::Locked)
    }

    pub fn warning(&self) -> Option<&str> {
        match self {
            Self::Locked => None,
            Self::Failed(reason) => Some(reason.as_str()),
        }
    }
}

/// Fixed-size secret buffer backed by heap memory locked against swapping (`VirtualLock`/`mlock`)
/// and deterministically overwritten with zeros on drop.
///
/// Intentionally implements neither `Clone`, `Debug`, nor `Display` to prevent accidental secret
/// duplication or logging.
pub struct LockedArray<const N: usize> {
    data: Box<[u8; N]>,
    lock_status: MemoryLockStatus,
}

impl<const N: usize> LockedArray<N> {
    /// Creates a new locked buffer initialized from `bytes` and immediately zeroizes
    /// the caller's stack buffer in place.
    pub fn new(bytes: &mut [u8; N]) -> Self {
        let mut data = Box::new([0u8; N]);
        data.copy_from_slice(bytes);
        bytes.zeroize();

        let lock_status = lock_memory(data.as_ptr(), N);
        Self { data, lock_status }
    }

    /// Creates a zero-initialized locked buffer.
    pub fn zeroed() -> Self {
        let data = Box::new([0u8; N]);
        let lock_status = lock_memory(data.as_ptr(), N);
        Self { data, lock_status }
    }

    /// Returns the OS memory-lock status so callers can warn the user if locking failed.
    pub fn lock_status(&self) -> &MemoryLockStatus {
        &self.lock_status
    }

    /// Borrows the underlying secret bytes.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.data
    }

    /// Mutably borrows the underlying secret bytes.
    pub fn as_bytes_mut(&mut self) -> &mut [u8; N] {
        &mut self.data
    }
}

impl<const N: usize> Drop for LockedArray<N> {
    fn drop(&mut self) {
        // Always zeroize BEFORE unlocking so plaintext cannot be paged out during teardown.
        self.data.zeroize();
        if self.lock_status.is_locked() {
            unlock_memory(self.data.as_ptr(), N);
        }
    }
}

#[cfg(unix)]
fn lock_memory(ptr: *const u8, len: usize) -> MemoryLockStatus {
    if len == 0 {
        return MemoryLockStatus::Locked;
    }
    // SAFETY: `ptr` points to a valid, heap-allocated `[u8; len]` owned by `LockedArray`
    // that remains live and at a stable address until `Drop` unlocks it.
    let rc = unsafe { libc::mlock(ptr.cast::<libc::c_void>(), len) };
    if rc == 0 {
        MemoryLockStatus::Locked
    } else {
        let err = std::io::Error::last_os_error();
        MemoryLockStatus::Failed(format!("mlock failed: {err}"))
    }
}

#[cfg(unix)]
fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: `ptr` and `len` match the exact allocation previously locked in `lock_memory`,
    // and the buffer is still live during `Drop`.
    let _ = unsafe { libc::munlock(ptr.cast::<libc::c_void>(), len) };
}

#[cfg(windows)]
fn lock_memory(ptr: *const u8, len: usize) -> MemoryLockStatus {
    if len == 0 {
        return MemoryLockStatus::Locked;
    }
    // SAFETY: `ptr` points to a valid, heap-allocated `[u8; len]` owned by `LockedArray`
    // with a stable heap address until `Drop` calls `VirtualUnlock`.
    let ok = unsafe {
        windows_sys::Win32::System::Memory::VirtualLock(ptr.cast::<core::ffi::c_void>(), len)
    };
    if ok != 0 {
        MemoryLockStatus::Locked
    } else {
        let err = std::io::Error::last_os_error();
        MemoryLockStatus::Failed(format!("VirtualLock failed: {err}"))
    }
}

#[cfg(windows)]
fn unlock_memory(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: `ptr` and `len` match the exact allocation previously locked with `VirtualLock`,
    // and the allocation is still live inside `Drop`.
    let _ = unsafe {
        windows_sys::Win32::System::Memory::VirtualUnlock(ptr.cast::<core::ffi::c_void>(), len)
    };
}

#[cfg(not(any(unix, windows)))]
fn lock_memory(_ptr: *const u8, _len: usize) -> MemoryLockStatus {
    MemoryLockStatus::Failed("memory locking is unsupported on this OS".to_owned())
}

#[cfg(not(any(unix, windows)))]
fn unlock_memory(_ptr: *const u8, _len: usize) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_array_stores_and_reports_status() {
        let mut raw = [0xA5u8; 32];
        let arr = LockedArray::new(&mut raw);
        assert_eq!(raw, [0u8; 32], "caller stack buffer must be zeroized");
        assert_eq!(arr.as_bytes(), &[0xA5u8; 32]);
        // Status must be explicitly reported (either Locked or a non-empty Failed reason).
        if let MemoryLockStatus::Failed(msg) = arr.lock_status() {
            assert_ne!(msg, "");
        }
    }
}
