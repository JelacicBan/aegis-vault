//! Cross-platform removable USB drive discovery and volume capability queries.
//!
//! Supports deterministic testing via the `AEGIS_USB_SCAN_DIRS` environment variable
//! (comma- or platform-path-separator-delimited list of directories treated as removable drives).

use std::path::{Path, PathBuf};

/// Metadata about a mounted removable (or external USB) drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovableDrive {
    pub root_path: PathBuf,
    pub label: String,
    pub serial: Option<u32>,
    pub filesystem: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_removable: bool,
}

/// Lists mounted removable USB drives (plus any directories injected via `AEGIS_USB_SCAN_DIRS`).
#[must_use]
pub fn list_removable_drives() -> Vec<RemovableDrive> {
    let mut drives = scan_override_dirs();
    drives.extend(list_platform_drives(false));
    dedup_drives(drives)
}

/// Lists candidate root directories that may hold an Aegis USB Key:
/// all removable drives, any directories in `AEGIS_USB_SCAN_DIRS`, plus non-system local
/// external fixed drives (such as USB SSDs that report `DRIVE_FIXED` on Windows).
#[must_use]
pub fn list_candidate_key_roots() -> Vec<RemovableDrive> {
    let mut drives = scan_override_dirs();
    drives.extend(list_platform_drives(true));
    dedup_drives(drives)
}

/// Returns whether the filesystem hosting `path` supports persistent owner-only ACLs/permissions.
///
/// - On Windows: returns `true` for NTFS/ReFS (`FILE_PERSISTENT_ACLS` flag set), and `false` for
///   FAT32/exFAT USB flash drives that have no DACL support.
/// - On Unix: returns `true` for POSIX filesystems and `false` only for known non-POSIX mounts
///   (`vfat`, `exfat`, `msdos`, `fat32`) where `chmod` may fail with `EPERM`.
#[must_use]
pub fn volume_supports_acls(path: &Path) -> bool {
    volume_supports_acls_impl(path)
}

fn scan_override_dirs() -> Vec<RemovableDrive> {
    let Ok(raw) = std::env::var("AEGIS_USB_SCAN_DIRS") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in raw.split([',', ';']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = PathBuf::from(trimmed);
        if p.is_dir() {
            let label = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("USB-Test")
                .to_owned();
            out.push(RemovableDrive {
                root_path: p,
                label,
                serial: None,
                filesystem: "SIMULATED".to_owned(),
                total_bytes: 0,
                free_bytes: 0,
                is_removable: true,
            });
        }
    }
    out
}

fn dedup_drives(drives: Vec<RemovableDrive>) -> Vec<RemovableDrive> {
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut result = Vec::new();
    for d in drives {
        if !seen.contains(&d.root_path) {
            seen.push(d.root_path.clone());
            result.push(d);
        }
    }
    result
}

#[cfg(windows)]
fn list_platform_drives(include_non_system_fixed: bool) -> Vec<RemovableDrive> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_REMOVABLE;

    const DRIVE_FIXED_TYPE: u32 = 3;

    let system_drive_letter = std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.chars().next())
        .map_or('C', |c| c.to_ascii_uppercase());

    // SAFETY: `GetLogicalDrives` takes no arguments and returns a bitmask of active drive letters.
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return Vec::new();
    }

    let mut drives = Vec::new();
    for bit in 0u32..26u32 {
        if (mask & (1u32 << bit)) == 0 {
            continue;
        }
        let letter = char::from(b'A' + u8::try_from(bit).unwrap_or(0));
        // Skip legacy floppy drive letters A:/B: to avoid mechanical/virtual timeouts.
        if letter == 'A' || letter == 'B' {
            continue;
        }
        let root_str = format!("{letter}:\\");
        let wide_root: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: `wide_root` is a valid NUL-terminated UTF-16 root path (e.g. `E:\`).
        let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
        let is_removable = drive_type == DRIVE_REMOVABLE;
        let is_external_fixed = include_non_system_fixed
            && drive_type == DRIVE_FIXED_TYPE
            && letter != system_drive_letter;
        if !is_removable && !is_external_fixed {
            continue;
        }

        let mut vol_name = [0u16; 261];
        let mut fs_name = [0u16; 64];
        let mut serial: u32 = 0;
        let mut max_comp: u32 = 0;
        let mut fs_flags: u32 = 0;

        // SAFETY: All pointers reference valid stack buffers with matching lengths; `wide_root`
        // is NUL-terminated UTF-16. Returns 0 when media is not inserted (e.g., empty card reader).
        let vol_ok = unsafe {
            GetVolumeInformationW(
                wide_root.as_ptr(),
                vol_name.as_mut_ptr(),
                u32::try_from(vol_name.len()).unwrap_or(260),
                &raw mut serial,
                &raw mut max_comp,
                &raw mut fs_flags,
                fs_name.as_mut_ptr(),
                u32::try_from(fs_name.len()).unwrap_or(63),
            )
        };
        if vol_ok == 0 {
            continue;
        }

        let label = utf16_z_to_string(&vol_name);
        let filesystem = utf16_z_to_string(&fs_name);

        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: `wide_root` is NUL-terminated UTF-16 and all out-pointers are valid stack u64s.
        let _ = unsafe {
            GetDiskFreeSpaceExW(
                wide_root.as_ptr(),
                &raw mut free_avail,
                &raw mut total_bytes,
                &raw mut total_free,
            )
        };

        drives.push(RemovableDrive {
            root_path: PathBuf::from(&root_str),
            label: if label.is_empty() {
                format!("USB ({letter}:)")
            } else {
                label
            },
            serial: Some(serial),
            filesystem,
            total_bytes,
            free_bytes: free_avail,
            is_removable,
        });
    }
    drives
}

#[cfg(windows)]
fn utf16_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_owned()
}

#[cfg(windows)]
fn volume_supports_acls_impl(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

    const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;

    let Some(root_str) = windows_volume_root(path) else {
        return true;
    };
    let wide_root: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();
    let mut fs_flags: u32 = 0;
    // SAFETY: `wide_root` is NUL-terminated UTF-16; null pointers for unused output buffers are
    // explicitly documented as optional by Win32 `GetVolumeInformationW`.
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut fs_flags,
            std::ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        // Fail closed on unknown volumes.
        return true;
    }
    (fs_flags & FILE_PERSISTENT_ACLS) != 0
}

#[cfg(windows)]
fn windows_volume_root(path: &Path) -> Option<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let s = abs.to_string_lossy();
    let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let mut chars = trimmed.chars();
    let letter = chars.next()?;
    let colon = chars.next()?;
    if letter.is_ascii_alphabetic() && colon == ':' {
        return Some(format!("{}:\\", letter.to_ascii_uppercase()));
    }
    None
}

#[cfg(target_os = "linux")]
fn list_platform_drives(include_non_system_fixed: bool) -> Vec<RemovableDrive> {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let mut drives = Vec::new();
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else {
            continue;
        };
        let Some(raw_mount) = parts.next() else {
            continue;
        };
        let Some(fs_type) = parts.next() else {
            continue;
        };
        if !dev.starts_with("/dev/") {
            continue;
        }
        let mount_path = PathBuf::from(unescape_proc_mount(raw_mount));
        if mount_path == Path::new("/") || mount_path.starts_with("/boot") {
            continue;
        }

        let removable_sysfs = linux_device_is_removable(dev);
        let under_media =
            mount_path.starts_with("/media/") || mount_path.starts_with("/run/media/");
        let is_removable = removable_sysfs || under_media;
        let is_external_mnt = include_non_system_fixed && mount_path.starts_with("/mnt/");
        if !is_removable && !is_external_mnt {
            continue;
        }

        let label = mount_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("USB")
            .to_owned();
        drives.push(RemovableDrive {
            root_path: mount_path,
            label,
            serial: None,
            filesystem: fs_type.to_uppercase(),
            total_bytes: 0,
            free_bytes: 0,
            is_removable,
        });
    }
    drives
}

#[cfg(target_os = "linux")]
fn linux_device_is_removable(dev: &str) -> bool {
    let Some(name) = dev.strip_prefix("/dev/") else {
        return false;
    };
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
    let base = base.strip_suffix('p').unwrap_or(base);
    let sys_path = format!("/sys/block/{base}/removable");
    std::fs::read_to_string(sys_path).is_ok_and(|s| s.trim() == "1")
}

#[cfg(target_os = "linux")]
fn unescape_proc_mount(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(target_os = "linux")]
fn volume_supports_acls_impl(path: &Path) -> bool {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return true;
    };
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        return true;
    };
    let mut best_len = 0usize;
    let mut best_fs = String::new();
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next();
        let Some(raw_mount) = parts.next() else {
            continue;
        };
        let Some(fs_type) = parts.next() else {
            continue;
        };
        let mp = PathBuf::from(unescape_proc_mount(raw_mount));
        if abs.starts_with(&mp) {
            let len = mp.as_os_str().len();
            if len >= best_len {
                best_len = len;
                best_fs = fs_type.to_ascii_lowercase();
            }
        }
    }
    !matches!(best_fs.as_str(), "vfat" | "exfat" | "msdos" | "fat32")
}

#[cfg(all(unix, not(target_os = "linux")))]
fn list_platform_drives(_include_non_system_fixed: bool) -> Vec<RemovableDrive> {
    let mut drives = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/Volumes") {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "Macintosh HD" || !path.is_dir() {
                continue;
            }
            drives.push(RemovableDrive {
                root_path: path,
                label: name,
                serial: None,
                filesystem: "VOLUME".to_owned(),
                total_bytes: 0,
                free_bytes: 0,
                is_removable: true,
            });
        }
    }
    drives
}

#[cfg(all(unix, not(target_os = "linux")))]
fn volume_supports_acls_impl(_path: &Path) -> bool {
    true
}

#[cfg(not(any(unix, windows)))]
fn list_platform_drives(_include_non_system_fixed: bool) -> Vec<RemovableDrive> {
    Vec::new()
}

#[cfg(not(any(unix, windows)))]
fn volume_supports_acls_impl(_path: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_supports_acls_true_for_tempdir() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(volume_supports_acls(dir.path()));
    }
}
