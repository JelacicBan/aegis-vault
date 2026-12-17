use std::fs::{File, OpenOptions};
use std::path::Path;

use crate::error::OsError;

/// Creates a brand-new file (`create_new(true)`) with owner-only permissions.
///
/// Fails if the target already exists (preventing symlink or race-condition overwrites).
pub fn create_private_file(path: &Path) -> Result<File, OsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        Ok(file)
    }

    #[cfg(windows)]
    {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        set_owner_only_permissions(path)?;
        Ok(file)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        Ok(file)
    }
}

/// Restricts an existing file's permissions to the current user only.
///
/// - Unix: `0o600` (`rw-------`). On non-POSIX mounts (`vfat`/`exfat`), skips `chmod` when unsupported.
/// - Windows: replaces the DACL with a protected DACL granting `GENERIC_ALL` solely to the
///   current process token's user SID (stripping inherited permissions) on NTFS/ReFS volumes.
///   On FAT32/exFAT removable USB drives (`FILE_PERSISTENT_ACLS == 0`), returns `Ok(())`.
pub fn set_owner_only_permissions(path: &Path) -> Result<(), OsError> {
    if !crate::usb::volume_supports_acls(path) {
        return Ok(());
    }
    set_owner_only_permissions_impl(path)
}

/// Atomically replaces `target_path` with `temp_path`, ensuring durability.
pub fn atomic_replace(temp_path: &Path, target_path: &Path) -> Result<(), OsError> {
    atomic_replace_impl(temp_path, target_path)
}

/// Best-effort secure file deletion: overwrites the file in place with zeros (`fsync`),
/// then CSPRNG random bytes (`fsync`), truncates to 0 (`fsync`), and unlinks the file.
///
/// Note: On SSDs with wear-leveling, previous NAND blocks cannot be guaranteed erased by
/// user-space overwrites; however, this scrubs resident NTFS MFT data and directory entries.
pub fn secure_delete_file(path: &Path) -> Result<(), OsError> {
    use std::io::{Seek, SeekFrom, Write};

    if !path.exists() {
        return Ok(());
    }
    let len = std::fs::metadata(path)?.len();
    if len > 0 {
        let mut file = OpenOptions::new().write(true).open(path)?;
        let chunk_size = usize::try_from(len.min(65_536)).unwrap_or(65_536);

        // Pass 1: zeros
        let zeros = vec![0u8; chunk_size];
        let mut remaining = len;
        while remaining > 0 {
            let n = usize::try_from(remaining.min(chunk_size as u64)).unwrap_or(chunk_size);
            file.write_all(&zeros[..n])?;
            remaining -= n as u64;
        }
        file.sync_all()?;

        // Pass 2: CSPRNG random bytes
        file.seek(SeekFrom::Start(0))?;
        let mut rand_buf = vec![0u8; chunk_size];
        let mut remaining = len;
        while remaining > 0 {
            let n = usize::try_from(remaining.min(chunk_size as u64)).unwrap_or(chunk_size);
            getrandom::getrandom(&mut rand_buf[..n])
                .map_err(|e| OsError::Io(std::io::Error::other(format!("CSPRNG failed: {e}"))))?;
            file.write_all(&rand_buf[..n])?;
            remaining -= n as u64;
        }
        file.sync_all()?;

        file.set_len(0)?;
        file.sync_all()?;
    }
    std::fs::remove_file(path)?;
    Ok(())
}

#[cfg(unix)]
fn set_owner_only_permissions_impl(path: &Path) -> Result<(), OsError> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms)
        .map_err(|e| OsError::PermissionFailed(format!("chmod 0600 failed: {e}")))
}

#[cfg(unix)]
fn atomic_replace_impl(temp_path: &Path, target_path: &Path) -> Result<(), OsError> {
    std::fs::rename(temp_path, target_path)?;
    if let Some(parent) = target_path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir) = File::open(dir_path) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
#[allow(clippy::too_many_lines)]
fn set_owner_only_permissions_impl(path: &Path) -> Result<(), OsError> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_ALL, HANDLE,
        HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, SET_ACCESS, SE_FILE_OBJECT,
        TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE,
        PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for the current process, and
    // `token` is a valid out-pointer. Closed before returning.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if ok == 0 {
        return Err(OsError::PermissionFailed(format!(
            "OpenProcessToken failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let result = (|| -> Result<(), OsError> {
        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer length with null buffer and 0 size is documented by Win32.
        let _ = unsafe {
            GetTokenInformation(token, TokenUser, null_mut(), 0, &raw mut needed)
        };
        let last_err = std::io::Error::last_os_error();
        if needed == 0
            || last_err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER.cast_signed())
        {
            return Err(OsError::PermissionFailed(format!(
                "GetTokenInformation size query failed: {last_err}"
            )));
        }

        let buf_len = usize::try_from(needed)
            .map_err(|_| OsError::PermissionFailed("invalid token buffer size".to_owned()))?;
        let word_size = std::mem::size_of::<usize>();
        let word_count = buf_len.div_ceil(word_size).max(1);
        let mut buf = vec![0usize; word_count];
        // SAFETY: `buf` is `usize`-aligned (>= `align_of::<TOKEN_USER>()`), has at least `needed`
        // bytes, and remains live for the duration of `GetTokenInformation` and `SetNamedSecurityInfoW`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<core::ffi::c_void>(),
                needed,
                &raw mut needed,
            )
        };
        if ok == 0 {
            return Err(OsError::PermissionFailed(format!(
                "GetTokenInformation failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // SAFETY: `buf` is `usize`-aligned (matching `TOKEN_USER` alignment on Windows),
        // `GetTokenInformation(TokenUser)` initialized a valid `TOKEN_USER` at offset 0, and
        // `buf` stays live until after `SetNamedSecurityInfoW` finishes.
        let user_sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: user_sid.cast::<u16>(),
            },
        };

        let mut new_dacl: *mut ACL = null_mut();
        // SAFETY: `ea` points to a valid `EXPLICIT_ACCESS_W` referencing `user_sid` in `buf`.
        // On success, `new_dacl` is allocated by Win32 and freed via `LocalFree` below.
        let status = unsafe { SetEntriesInAclW(1, &raw const ea, null(), &raw mut new_dacl) };
        if status != ERROR_SUCCESS {
            return Err(OsError::PermissionFailed(format!(
                "SetEntriesInAclW failed with Win32 code {status}"
            )));
        }

        let mut wide_path = to_wide_null(path);
        // SAFETY: `wide_path` is NUL-terminated UTF-16, and `new_dacl` is a valid ACL returned by
        // `SetEntriesInAclW`. `PROTECTED_DACL_SECURITY_INFORMATION` strips inherited ACEs.
        let sec_status = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new_dacl,
                null_mut(),
            )
        };

        // SAFETY: `new_dacl` was allocated by `SetEntriesInAclW` and is freed exactly once.
        unsafe {
            let _ = LocalFree(new_dacl.cast::<core::ffi::c_void>() as HLOCAL);
        }

        if sec_status != ERROR_SUCCESS {
            return Err(OsError::PermissionFailed(format!(
                "SetNamedSecurityInfoW failed with Win32 code {sec_status}"
            )));
        }
        Ok(())
    })();

    // SAFETY: `token` is a valid handle returned by `OpenProcessToken` and is closed once.
    unsafe {
        let _ = CloseHandle(token);
    }
    result
}

#[cfg(windows)]
fn atomic_replace_impl(temp_path: &Path, target_path: &Path) -> Result<(), OsError> {
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src = to_wide_null(temp_path);
    let dst = to_wide_null(target_path);
    // SAFETY: Both `src` and `dst` are valid NUL-terminated UTF-16 paths live for the duration
    // of `MoveFileExW`.
    let ok = unsafe {
        MoveFileExW(
            src.as_ptr(),
            dst.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(OsError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn set_owner_only_permissions_impl(_path: &Path) -> Result<(), OsError> {
    Err(OsError::PermissionFailed(
        "owner-only file permissions unsupported on this OS".to_owned(),
    ))
}

#[cfg(not(any(unix, windows)))]
fn atomic_replace_impl(temp_path: &Path, target_path: &Path) -> Result<(), OsError> {
    std::fs::rename(temp_path, target_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn private_file_and_atomic_replace_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = dir.path().join("tmp.file");
        let target = dir.path().join("target.file");

        let mut f = create_private_file(&tmp).expect("create private");
        f.write_all(b"secret").expect("write");
        f.sync_all().expect("sync");
        drop(f);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&tmp).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        atomic_replace(&tmp, &target).expect("atomic replace");
        assert!(!tmp.exists());
        assert_eq!(std::fs::read(&target).expect("read"), b"secret");

        secure_delete_file(&target).expect("secure delete");
        assert!(!target.exists());
        // Deleting a non-existent file is idempotent.
        secure_delete_file(&target).expect("secure delete idempotent");
    }
}
