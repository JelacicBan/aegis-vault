use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::OsError;

/// Default delay before automatically clearing a copied secret from the system clipboard.
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 15;

/// Handle returned after copying a secret to the clipboard.
///
/// Spawns a background timer that clears the clipboard after `timeout` ONLY if the clipboard
/// content still matches the copied secret (compared in constant time).
pub struct ClipboardGuard {
    expected: Arc<Zeroizing<Vec<u8>>>,
    cleared: Arc<AtomicBool>,
}

impl ClipboardGuard {
    /// Copies `secret` to the system clipboard (excluding Windows Clipboard History and Cloud
    /// Clipboard) and arms a background auto-clear timer for `timeout`.
    pub fn copy_secret(secret: &Zeroizing<String>, timeout: Duration) -> Result<Self, OsError> {
        write_clipboard_secret(secret.as_str())?;

        let expected = Arc::new(Zeroizing::new(secret.as_bytes().to_vec()));
        let cleared = Arc::new(AtomicBool::new(false));

        let expected_bg = Arc::clone(&expected);
        let cleared_bg = Arc::clone(&cleared);

        let _ = std::thread::Builder::new()
            .name("aegis-clip-clear".to_owned())
            .spawn(move || {
                std::thread::sleep(timeout);
                if !cleared_bg.swap(true, Ordering::AcqRel) {
                    let _ = clear_clipboard_if_matches(expected_bg.as_slice());
                }
            });

        Ok(Self { expected, cleared })
    }

    /// Immediately clears the clipboard if it still contains our copied secret.
    pub fn clear_now(&self) -> Result<bool, OsError> {
        if self.cleared.swap(true, Ordering::AcqRel) {
            return Ok(false);
        }
        clear_clipboard_if_matches(self.expected.as_slice())
    }
}

/// Constant-time comparison helper for clipboard verification.
pub fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Clears the system clipboard ONLY if its current text equals `expected` in constant time.
pub fn clear_clipboard_if_matches(expected: &[u8]) -> Result<bool, OsError> {
    let Some(current) = read_clipboard_text()? else {
        return Ok(false);
    };
    if ct_bytes_eq(current.as_bytes(), expected) {
        clear_clipboard()?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Unconditionally clears the system clipboard (used by explicit `lock` command).
pub fn clear_clipboard() -> Result<(), OsError> {
    clear_clipboard_impl()
}

#[cfg(windows)]
fn write_clipboard_secret(text: &str) -> Result<(), OsError> {
    use std::ptr::{copy_nonoverlapping, null_mut};
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };
    use zeroize::Zeroize;

    const CF_UNICODETEXT: u32 = 13;

    let mut utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = utf16.len().checked_mul(2).ok_or_else(|| {
        utf16.zeroize();
        OsError::ClipboardFailed("clipboard buffer size overflow".to_owned())
    })?;

    // SAFETY: `OpenClipboard(null_mut())` opens the clipboard associated with the current task.
    // Every exit path closes the clipboard via `CloseClipboard`.
    if unsafe { OpenClipboard(null_mut()) } == 0 {
        utf16.zeroize();
        return Err(OsError::ClipboardFailed(format!(
            "OpenClipboard failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let result = (|| -> Result<(), OsError> {
        // SAFETY: Clipboard is currently open by this thread.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(OsError::ClipboardFailed(format!(
                "EmptyClipboard failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // SAFETY: Allocates a moveable global memory block owned by the clipboard after
        // `SetClipboardData` succeeds (freed via `GlobalFree` if `SetClipboardData` fails).
        let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
        if hmem.is_null() {
            return Err(OsError::ClipboardFailed("GlobalAlloc failed".to_owned()));
        }

        // SAFETY: `hmem` is a valid global memory handle returned by `GlobalAlloc`.
        let dst = unsafe { GlobalLock(hmem) };
        if dst.is_null() {
            // SAFETY: `hmem` was not handed to the clipboard yet, so freeing it is valid.
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return Err(OsError::ClipboardFailed("GlobalLock failed".to_owned()));
        }

        // SAFETY: `dst` points to `byte_len` writable bytes matching `utf16` length in bytes.
        unsafe {
            copy_nonoverlapping(utf16.as_ptr().cast::<u8>(), dst.cast::<u8>(), byte_len);
            let _ = GlobalUnlock(hmem);
        }

        // SAFETY: Clipboard is open and `hmem` is a valid unlocked `GMEM_MOVEABLE` handle.
        if unsafe { SetClipboardData(CF_UNICODETEXT, hmem) }.is_null() {
            // SAFETY: `SetClipboardData` failed, so ownership of `hmem` remains with us.
            unsafe {
                let _ = GlobalFree(hmem);
            }
            return Err(OsError::ClipboardFailed(format!(
                "SetClipboardData(CF_UNICODETEXT) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        // Exclude from Windows 11 Clipboard History, Cloud Clipboard, and clipboard monitors.
        set_windows_dword_format("ExcludeClipboardContentFromMonitorProcessing", 0)?;
        set_windows_dword_format("CanIncludeInClipboardHistory", 0)?;
        set_windows_dword_format("CanUploadToCloudClipboard", 0)?;

        Ok(())
    })();

    utf16.zeroize();
    // SAFETY: Balances the successful `OpenClipboard` call above.
    unsafe {
        let _ = CloseClipboard();
    }
    result
}

#[cfg(windows)]
fn set_windows_dword_format(format_name: &str, value: u32) -> Result<(), OsError> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{RegisterClipboardFormatW, SetClipboardData};
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };

    let wide: Vec<u16> = format_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string.
    let fmt = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
    if fmt == 0 {
        return Err(OsError::ClipboardFailed(format!(
            "RegisterClipboardFormatW({format_name}) failed"
        )));
    }

    // SAFETY: Allocates 4 bytes for a Win32 DWORD clipboard format value.
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, 4) };
    if hmem.is_null() {
        return Err(OsError::ClipboardFailed(
            "GlobalAlloc for privacy format failed".to_owned(),
        ));
    }

    // SAFETY: `hmem` is valid; writing 4 bytes (`u32::to_ne_bytes`) is within bounds.
    let dst = unsafe { GlobalLock(hmem) };
    if dst.is_null() {
        // SAFETY: `hmem` has not been transferred to the clipboard.
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return Err(OsError::ClipboardFailed(
            "GlobalLock for privacy format failed".to_owned(),
        ));
    }
    // SAFETY: `dst` points to 4 valid writable bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(value.to_ne_bytes().as_ptr(), dst.cast::<u8>(), 4);
        let _ = GlobalUnlock(hmem);
    }

    // SAFETY: Caller holds the open clipboard; `hmem` is unlocked and valid.
    if unsafe { SetClipboardData(fmt, hmem) }.is_null() {
        // SAFETY: Transfer failed, so caller still owns `hmem`.
        unsafe {
            let _ = GlobalFree(hmem);
        }
        return Err(OsError::ClipboardFailed(format!(
            "SetClipboardData({format_name}) failed"
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn read_clipboard_text() -> Result<Option<Zeroizing<String>>, OsError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
    use zeroize::Zeroize;

    const CF_UNICODETEXT: u32 = 13;

    // SAFETY: Opens clipboard for reading; closed unconditionally below.
    if unsafe { OpenClipboard(null_mut()) } == 0 {
        return Err(OsError::ClipboardFailed(format!(
            "OpenClipboard failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let result = (|| -> Result<Option<Zeroizing<String>>, OsError> {
        // SAFETY: Clipboard is open by this thread.
        let hmem = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if hmem.is_null() {
            return Ok(None);
        }

        // SAFETY: `hmem` is a valid clipboard handle returned by `GetClipboardData(CF_UNICODETEXT)`.
        let ptr = unsafe { GlobalLock(hmem) };
        if ptr.is_null() {
            return Ok(None);
        }

        let mut wide = Vec::new();
        // SAFETY: `CF_UNICODETEXT` guarantees a NUL-terminated UTF-16 buffer; capped at 1 MiB
        // (524_288 u16 units) to avoid unbounded scans on corrupted clipboard data.
        unsafe {
            let u16_ptr = ptr.cast::<u16>();
            for i in 0..524_288usize {
                let ch = *u16_ptr.add(i);
                if ch == 0 {
                    break;
                }
                wide.push(ch);
            }
            let _ = GlobalUnlock(hmem);
        }

        let s = String::from_utf16_lossy(&wide);
        wide.zeroize();
        Ok(Some(Zeroizing::new(s)))
    })();

    // SAFETY: Balances `OpenClipboard`.
    unsafe {
        let _ = CloseClipboard();
    }
    result
}

#[cfg(windows)]
fn clear_clipboard_impl() -> Result<(), OsError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard,
    };

    // SAFETY: Opens clipboard and empties it before closing.
    if unsafe { OpenClipboard(null_mut()) } == 0 {
        return Err(OsError::ClipboardFailed(format!(
            "OpenClipboard failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: Clipboard is open by this thread.
    let ok = unsafe { EmptyClipboard() };
    // SAFETY: Balances `OpenClipboard`.
    unsafe {
        let _ = CloseClipboard();
    }
    if ok == 0 {
        return Err(OsError::ClipboardFailed(format!(
            "EmptyClipboard failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn write_clipboard_secret(text: &str) -> Result<(), OsError> {
    pipe_to_command("pbcopy", &[], text)
}

#[cfg(target_os = "macos")]
fn read_clipboard_text() -> Result<Option<Zeroizing<String>>, OsError> {
    read_from_command("pbpaste", &[])
}

#[cfg(target_os = "macos")]
fn clear_clipboard_impl() -> Result<(), OsError> {
    pipe_to_command("pbcopy", &[], "")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn write_clipboard_secret(text: &str) -> Result<(), OsError> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && pipe_to_command("wl-copy", &[], text).is_ok()
    {
        return Ok(());
    }
    if std::env::var_os("DISPLAY").is_some() {
        if pipe_to_command("xclip", &["-selection", "clipboard"], text).is_ok() {
            return Ok(());
        }
        if pipe_to_command("xsel", &["--clipboard", "--input"], text).is_ok() {
            return Ok(());
        }
    }
    Err(OsError::ClipboardFailed(
        "no supported clipboard utility available (wl-copy, xclip, or xsel)".to_owned(),
    ))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_clipboard_text() -> Result<Option<Zeroizing<String>>, OsError> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        if let Ok(res) = read_from_command("wl-paste", &["--no-newline"]) {
            return Ok(res);
        }
    }
    if std::env::var_os("DISPLAY").is_some() {
        if let Ok(res) = read_from_command("xclip", &["-selection", "clipboard", "-o"]) {
            return Ok(res);
        }
        if let Ok(res) = read_from_command("xsel", &["--clipboard", "--output"]) {
            return Ok(res);
        }
    }
    Err(OsError::ClipboardFailed(
        "no supported clipboard utility available (wl-paste, xclip, or xsel)".to_owned(),
    ))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn clear_clipboard_impl() -> Result<(), OsError> {
    if std::env::var_os("WAYLAND_DISPLAY").is_some()
        && pipe_to_command("wl-copy", &["--clear"], "").is_ok()
    {
        return Ok(());
    }
    write_clipboard_secret("")
}

#[cfg(unix)]
fn pipe_to_command(bin: &str, args: &[&str], input: &str) -> Result<(), OsError> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| OsError::ClipboardFailed(format!("failed to spawn {bin}: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| OsError::ClipboardFailed(format!("failed writing to {bin}: {e}")))?;
    }

    let status = child
        .wait()
        .map_err(|e| OsError::ClipboardFailed(format!("failed waiting on {bin}: {e}")))?;
    if !status.success() {
        return Err(OsError::ClipboardFailed(format!(
            "{bin} exited with non-zero status"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn read_from_command(bin: &str, args: &[&str]) -> Result<Option<Zeroizing<String>>, OsError> {
    use std::process::{Command, Stdio};

    let output = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| OsError::ClipboardFailed(format!("failed to run {bin}: {e}")))?;
    if !output.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    Ok(Some(Zeroizing::new(text)))
}

#[cfg(not(any(unix, windows)))]
fn write_clipboard_secret(_text: &str) -> Result<(), OsError> {
    Err(OsError::ClipboardFailed(
        "clipboard unsupported on this OS".to_owned(),
    ))
}

#[cfg(not(any(unix, windows)))]
fn read_clipboard_text() -> Result<Option<Zeroizing<String>>, OsError> {
    Err(OsError::ClipboardFailed(
        "clipboard unsupported on this OS".to_owned(),
    ))
}

#[cfg(not(any(unix, windows)))]
fn clear_clipboard_impl() -> Result<(), OsError> {
    Err(OsError::ClipboardFailed(
        "clipboard unsupported on this OS".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_bytes_eq_behaves_correctly() {
        assert!(ct_bytes_eq(b"secret-value", b"secret-value"));
        assert!(!ct_bytes_eq(b"secret-value", b"secret-valuE"));
        assert!(!ct_bytes_eq(b"short", b"longer"));
    }
}
