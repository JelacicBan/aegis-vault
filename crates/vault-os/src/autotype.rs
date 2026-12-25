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

    fn send_and_wipe(inputs: &mut [INPUT]) -> Result<(), OsError> {
        use std::sync::atomic::{compiler_fence, Ordering};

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

        // Wipe all keystroke UTF-16 scan codes from RAM immediately after SendInput.
        for item in inputs.iter_mut() {
            // SAFETY: `item` is a valid, aligned mutable reference to `INPUT`; an all-zero
            // bit pattern is valid for the C-ABI Win32 `INPUT` struct/union.
            unsafe {
                std::ptr::write_volatile(item, std::mem::zeroed());
            }
        }
        compiler_fence(Ordering::SeqCst);

        if sent == 0 {
            return Err(OsError::AutoTypeFailed(
                "Windows SendInput was blocked (target window may run elevated as Administrator)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    if !username.is_empty() {
        let mut user_inputs: Vec<INPUT> = Vec::with_capacity((username.len() + 2) * 2);
        make_unicode_events(username, &mut user_inputs);
        if !password.is_empty() {
            make_vk_events(VK_TAB, &mut user_inputs);
        }
        send_and_wipe(&mut user_inputs)?;
        if !password.is_empty() {
            // Give browsers / Electron login forms 60 ms to shift focus to the password input.
            std::thread::sleep(std::time::Duration::from_millis(60));
        }
    }

    if !password.is_empty() {
        let mut pw_inputs: Vec<INPUT> = Vec::with_capacity(password.len() * 2);
        make_unicode_events(password, &mut pw_inputs);
        send_and_wipe(&mut pw_inputs)?;
    }

    if press_enter && (!username.is_empty() || !password.is_empty()) {
        std::thread::sleep(std::time::Duration::from_millis(30));
        let mut enter_inputs: Vec<INPUT> = Vec::with_capacity(2);
        make_vk_events(VK_RETURN, &mut enter_inputs);
        send_and_wipe(&mut enter_inputs)?;
    }

    Ok(())
}
