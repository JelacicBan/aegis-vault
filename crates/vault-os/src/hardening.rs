use crate::error::OsError;

/// Disables OS core dumps and crash dump generation for the current process.
///
/// - Unix: sets `RLIMIT_CORE` to 0 and (on Linux) sets `PR_SET_DUMPABLE` to 0.
/// - Windows: suppresses crash error UI (`SetErrorMode`) and disables Windows Error Reporting UI
///   and dump collection flags (`WerSetFlags`).
pub fn disable_core_dumps() -> Result<(), OsError> {
    disable_core_dumps_impl()
}

/// Installs a panic hook that emits only a static message with no panic payload, variables,
/// paths, or backtraces, then aborts the process immediately.
pub fn install_secure_panic_hook() {
    std::panic::set_hook(Box::new(|_| {
        use std::io::Write;
        let _ = std::io::stderr()
            .write_all(b"Aegis Vault: fatal internal error; aborting without diagnostic dump.\n");
        let _ = std::io::stderr().flush();
        std::process::abort();
    }));
}

#[cfg(unix)]
fn disable_core_dumps_impl() -> Result<(), OsError> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a properly initialized `libc::rlimit` struct passed by valid pointer
    // for the duration of the `setrlimit` syscall.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(OsError::CoreDumpHardeningFailed(format!(
            "setrlimit(RLIMIT_CORE, 0) failed: {err}"
        )));
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `PR_SET_DUMPABLE` takes a single integer argument (0 = non-dumpable) and
        // no pointers; trailing zeros satisfy the variadic C ABI.
        let prc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if prc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(OsError::CoreDumpHardeningFailed(format!(
                "prctl(PR_SET_DUMPABLE, 0) failed: {err}"
            )));
        }
    }

    Ok(())
}

#[cfg(windows)]
fn disable_core_dumps_impl() -> Result<(), OsError> {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WerSetFlags, WER_FAULT_REPORTING_NO_UI,
    };

    // SAFETY: `SetErrorMode` takes a plain bitmask of process error-mode flags with no pointers
    // and is thread-safe for startup initialization.
    let _prev = unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };

    // SAFETY: `WerSetFlags` accepts a plain bitmask of WER flags with no pointer parameters
    // and returns an HRESULT (`>= 0` indicates success).
    let hr = unsafe { WerSetFlags(WER_FAULT_REPORTING_NO_UI) };
    if hr < 0 {
        return Err(OsError::CoreDumpHardeningFailed(format!(
            "WerSetFlags failed with HRESULT 0x{:08x}",
            hr.cast_unsigned()
        )));
    }

    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn disable_core_dumps_impl() -> Result<(), OsError> {
    Err(OsError::CoreDumpHardeningFailed(
        "core dump disabling is unsupported on this OS".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_core_dumps_succeeds() {
        disable_core_dumps().expect("disabling core dumps should succeed on host OS");
    }
}
