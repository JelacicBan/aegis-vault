//! Offline Global Auto-Type via native OS keyboard input (zero clipboard trace).
//!
//! On Windows 11, uses Win32 `SendInput` with `KEYEVENTF_UNICODE` so arbitrary Unicode
//! characters and symbols type identically on German QWERTZ, US QWERTY, and all other
//! keyboard layouts without touching the clipboard.

use crate::error::OsError;

/// Types `username`, optionally presses `Tab`, types `password`, and optionally presses `Enter`
/// directly into the currently focused OS window.
///
/// Caller is responsible for minimizing Aegis Vault and waiting ~300–400 ms so focus returns
/// to the target application before calling this function.
pub fn auto_type_credentials(
    username: &str,
    password: &str,
    press_enter: bool,
) -> Result<(), OsError> {
    #[cfg(target_os = "windows")]
    {
        windows_send_credentials(username, password, press_enter)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (username, password, press_enter);
        Err(OsError::AutoTypeFailed(
            "Global Auto-Type is natively supported on Windows 11 (use Copy with 15s Auto-Clear on this OS)"
                .to_owned(),
        ))
    }
}

#[cfg(target_os = "windows")]
fn windows_send_credentials(
    username: &str,
    password: &str,
    press_enter: bool,
) -> Result<(), OsError> {
    use std::mem::size_of;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE,
        VK_RETURN, VK_TAB,
    };

    fn make_unicode_events(s: &str, out: &mut Vec<INPUT>) {
        for code_unit in s.encode_utf16() {
            let down = INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: 0,
                        wScan: code_unit,
                        dwFlags: KEYEVENTF_UNICODE,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            let up = INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: 0,
                        wScan: code_unit,
                        dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            out.push(down);
            out.push(up);
        }
    }

    fn make_vk_events(vk: u16, out: &mut Vec<INPUT>) {
        let down = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: 0,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        let up = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        out.push(down);
        out.push(up);
    }

    let mut inputs: Vec<INPUT> = Vec::with_capacity((username.len() + password.len() + 4) * 2);
    if !username.is_empty() {
        make_unicode_events(username, &mut inputs);
        if !password.is_empty() {
            make_vk_events(VK_TAB, &mut inputs);
        }
    }
    if !password.is_empty() {
        make_unicode_events(password, &mut inputs);
    }
    if press_enter && (!username.is_empty() || !password.is_empty()) {
        make_vk_events(VK_RETURN, &mut inputs);
    }
    if inputs.is_empty() {
        return Ok(());
    }

    let count = u32::try_from(inputs.len())
        .map_err(|_| OsError::AutoTypeFailed("Auto-Type sequence too long".to_owned()))?;
    let cb_size = i32::try_from(size_of::<INPUT>())
        .map_err(|_| OsError::AutoTypeFailed("invalid INPUT struct size".to_owned()))?;

    // SAFETY: `inputs.as_ptr()` points to `count` valid, initialized `INPUT` structs of size `cb_size`.
    // `SendInput` only reads from the buffer synchronously and does not retain the pointer.
    let sent = unsafe { SendInput(count, inputs.as_ptr(), cb_size) };
    if sent == 0 {
        return Err(OsError::AutoTypeFailed(
            "Windows SendInput was blocked (target window may run elevated as Administrator)".to_owned(),
        ));
    }
    Ok(())
}
