use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use vault_core::audit::DEFAULT_MAX_PASSWORD_AGE_DAYS;
use vault_core::model::current_unix_timestamp;
use vault_core::{
    audit_vault, generate_diceware_passphrase, generate_password, generate_totp_code,
    load_secret_key_file, load_vault_file, save_vault_atomic, BruteForceGuard, GeneratorOptions,
    SecretKey, UnlockedVault, VaultEntry, VaultError,
};
use vault_os::{ClipboardGuard, DEFAULT_CLIPBOARD_CLEAR_SECS};
use zeroize::Zeroizing;

use crate::prompt::{prompt_master_password, prompt_secret, prompt_secret_key, prompt_text};

/// Runs an interactive zero-knowledge CLI session with `mlock`/`VirtualLock`-protected
/// in-memory vault key and automatic inactivity auto-lock.
///
/// Commands inside session:
/// `list`, `search <q>`, `add <title>`, `get <selector> [--reveal] [--copy]`,
/// `totp <selector>`, `gen`, `audit`, `lock`, `unlock`, `status`, `help`, `quit`.
#[allow(clippy::too_many_lines)]
pub fn run_interactive_session(
    vault_path: &Path,
    key_file: Option<&Path>,
    initial_vault: UnlockedVault,
    auto_lock_override: Option<u64>,
) -> Result<(), VaultError> {
    let mut active: Option<UnlockedVault> = Some(initial_vault);
    let mut last_activity = Instant::now();
    let mut active_clipboard: Option<ClipboardGuard> = None;

    let mut auto_lock_secs = auto_lock_override.unwrap_or_else(|| {
        active
            .as_ref()
            .map_or(vault_core::DEFAULT_AUTO_LOCK_SECS, |v| {
                v.payload().metadata.auto_lock_secs
            })
    });

    println!("Aegis Vault interactive session unlocked (auto-lock: {auto_lock_secs}s).");
    println!("Type `help` for commands, `lock` to zeroize keys immediately, `quit` to exit.");

    loop {
        // Check inactivity auto-lock before processing next command.
        if active.is_some()
            && auto_lock_secs > 0
            && last_activity.elapsed() >= Duration::from_secs(auto_lock_secs)
        {
            active = None; // Immediately drops & zeroizes VaultKey and VaultPayload.
            if let Some(guard) = active_clipboard.take() {
                let _ = guard.clear_now();
            }
            println!("[AUTO-LOCK] Inactivity limit ({auto_lock_secs}s) reached; vault keys zeroized.");
        }

        let prompt_str = if active.is_some() {
            "aegis[unlocked]> "
        } else {
            "aegis[locked]> "
        };
        print!("{prompt_str}");
        let _ = io::stdout().flush();

        let mut line = String::new();
        let read = io::stdin().read_line(&mut line)?;
        if read == 0 {
            break;
        }

        // Re-check auto-lock after waiting for input!
        if active.is_some()
            && auto_lock_secs > 0
            && last_activity.elapsed() >= Duration::from_secs(auto_lock_secs)
        {
            active = None;
            if let Some(guard) = active_clipboard.take() {
                let _ = guard.clear_now();
            }
            println!("[AUTO-LOCK] Session timed out while idle; vault keys zeroized.");
        }
        last_activity = Instant::now();

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let cmd = parts.next().unwrap_or("");
        let rest: Vec<&str> = parts.collect();

        match cmd {
            "quit" | "exit" | "q" => {
                drop(active.take());
                if let Some(guard) = active_clipboard.take() {
                    let _ = guard.clear_now();
                }
                println!("Vault locked and all in-memory keys zeroized. Goodbye.");
                break;
            }
            "help" | "?" => {
                println!("Session commands:");
                println!("  list                         List all entries");
                println!("  search <query>               Search entries");
                println!("  add <title>                  Add a new entry interactively");
                println!("  get <selector> [--reveal|--copy]  Show entry (masked by default)");
                println!("  totp <selector>              Show current RFC 6238 TOTP code");
                println!("  gen [diceware]               Generate strong password or EFF passphrase");
                println!("  audit                        Run offline password security audit");
                println!("  lock                         Immediately lock vault & zeroize RAM keys");
                println!("  unlock                       Unlock vault with Master Password");
                println!("  status                       Show lock status and entry count");
                println!("  quit                         Lock and exit session");
            }
            "status" => {
                if let Some(ref v) = active {
                    let remaining = auto_lock_secs.saturating_sub(last_activity.elapsed().as_secs());
                    println!(
                        "State: UNLOCKED | Entries: {} | Key generation: {} | Auto-lock in: {}s",
                        v.payload().entries.len(),
                        v.header().key_generation,
                        remaining
                    );
                } else {
                    println!("State: LOCKED (no keys in memory)");
                }
            }
            "lock" => {
                if active.take().is_some() {
                    if let Some(guard) = active_clipboard.take() {
                        let _ = guard.clear_now();
                    }
                    println!("Vault LOCKED. VaultKey and decrypted entries zeroized from memory.");
                } else {
                    println!("Vault is already locked.");
                }
            }
            "unlock" => {
                if active.is_some() {
                    println!("Vault is already unlocked.");
                    continue;
                }
                match unlock_vault_interactive(vault_path, key_file) {
                    Ok(v) => {
                        if auto_lock_override.is_none() {
                            auto_lock_secs = v.payload().metadata.auto_lock_secs;
                        }
                        for w in v.lock_warnings() {
                            eprintln!("[SECURITY WARNING] {w}");
                        }
                        println!(
                            "Vault UNLOCKED ({} entries, key generation {}).",
                            v.payload().entries.len(),
                            v.header().key_generation
                        );
                        active = Some(v);
                        last_activity = Instant::now();
                    }
                    Err(e) => eprintln!("Unlock failed: {e}"),
                }
            }
            "gen" => {
                if rest.first().copied() == Some("diceware") {
                    match generate_diceware_passphrase(6, "-") {
                        Ok(p) => println!("Diceware (6 EFF words): {}", p.as_str()),
                        Err(e) => eprintln!("Error: {e}"),
                    }
                } else {
                    match generate_password(GeneratorOptions::default()) {
                        Ok(p) => println!("Generated password (24 chars): {}", p.as_str()),
                        Err(e) => eprintln!("Error: {e}"),
                    }
                }
            }
            "list" => {
                let Some(ref v) = active else {
                    eprintln!("Vault is locked. Run `unlock` first.");
                    continue;
                };
                print_entry_list(&v.payload().entries);
            }
            "search" => {
                let Some(ref v) = active else {
                    eprintln!("Vault is locked. Run `unlock` first.");
                    continue;
                };
                let query = rest.join(" ");
                let matches: Vec<VaultEntry> = v
                    .payload()
                    .search(&query, None, false)
                    .into_iter()
                    .cloned()
                    .collect();
                print_entry_list(&matches);
            }
            "add" => {
                let Some(ref mut v) = active else {
                    eprintln!("Vault is locked. Run `unlock` first.");
                    continue;
                };
                let title = if rest.is_empty() {
                    prompt_text("Title: ")?
                } else {
                    rest.join(" ")
                };
                let username = prompt_text("Username: ")?;
                let pw_raw = prompt_secret("Password (leave empty to auto-generate 24-char CSPRNG): ")?;
                let password = if pw_raw.is_empty() {
                    generate_password(GeneratorOptions::default())?
                } else {
                    pw_raw
                };
                let url_str = prompt_text("URL (optional): ")?;
                let mut entry = VaultEntry::new(title, username, password.as_str().to_owned())?;
                if !url_str.trim().is_empty() {
                    entry.url = Some(url_str.trim().to_owned());
                }
                let id_short = entry.short_id();
                let title_disp = entry.title.clone();
                v.payload_mut().add_entry(entry)?;
                let sealed = v.seal()?;
                save_vault_atomic(vault_path, &sealed)?;
                println!("Added entry `{title_disp}` [{id_short}] and saved vault atomically.");
            }
            "get" => {
                let Some(ref v) = active else {
                    eprintln!("Vault is locked. Run `unlock` first.");
                    continue;
                };
                let reveal = rest.contains(&"--reveal");
                let copy = rest.contains(&"--copy");
                let selector_parts: Vec<&str> = rest
                    .iter()
                    .copied()
                    .filter(|s| *s != "--reveal" && *s != "--copy")
                    .collect();
                let selector = selector_parts.join(" ");
                if selector.is_empty() {
                    eprintln!("Usage: get <title-or-id> [--reveal] [--copy]");
                    continue;
                }
                match v.payload().find_entry(&selector) {
                    Some(entry) => {
                        println!("ID:       {}", entry.id_hex());
                        println!("Title:    {}", entry.title);
                        println!("Username: {}", entry.username);
                        if reveal {
                            println!("Password: {}", entry.password);
                        } else {
                            println!("Password: •••••••••••• (use --reveal or --copy)");
                        }
                        if let Some(url) = &entry.url {
                            println!("URL:      {url}");
                        }
                        if !entry.tags.is_empty() {
                            println!("Tags:     {}", entry.tags.join(", "));
                        }
                        if let Some(totp) = &entry.totp_secret {
                            let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
                            if let Ok((code, rem)) = generate_totp_code(totp, now) {
                                println!("TOTP:     {} ({rem}s remaining)", code.as_str());
                            }
                        }
                        if copy {
                            let sec = Zeroizing::new(entry.password.clone());
                            match ClipboardGuard::copy_secret(
                                &sec,
                                Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
                            ) {
                                Ok(guard) => {
                                    active_clipboard = Some(guard);
                                    println!(
                                        "Password copied to clipboard (auto-clear in {DEFAULT_CLIPBOARD_CLEAR_SECS}s)."
                                    );
                                }
                                Err(e) => eprintln!("Clipboard error: {e}"),
                            }
                        }
                    }
                    None => eprintln!("Entry not found: `{selector}`"),
                }
            }
            "totp" => {
                let Some(ref v) = active else {
                    eprintln!("Vault is locked. Run `unlock` first.");
                    continue;
                };
                let selector = rest.join(" ");
                match v.payload().find_entry(&selector) {
                    Some(entry) => match &entry.totp_secret {
                        Some(secret) => {
                            let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
                            match generate_totp_code(secret, now) {
                                Ok((code, rem)) => {
                                    println!("{} TOTP: {} ({rem}s remaining)", entry.title, code.as_str());
                                }
                                Err(e) => eprintln!("TOTP error: {e}"),
                            }
                        }
                        None => eprintln!("Entry `{}` has no TOTP secret configured.", entry.title),
                    },
                    None => eprintln!("Entry not found: `{selector}`"),
                }
            }
            "audit" => {
                let Some(ref v) = active else {
                    eprintln!("Vault is locked. Run `unlock` first.");
                    continue;
                };
                match audit_vault(v.payload(), DEFAULT_MAX_PASSWORD_AGE_DAYS) {
                    Ok(report) => {
                        println!("Offline Audit ({} entries):", report.total_entries);
                        println!("  Weak passwords:      {}", report.weak_entries.len());
                        println!("  Duplicate groups:    {}", report.duplicate_groups.len());
                        println!("  Old passwords (>180d): {}", report.old_entries.len());
                    }
                    Err(e) => eprintln!("Audit failed: {e}"),
                }
            }
            other => {
                eprintln!("Unknown session command `{other}`. Type `help` for available commands.");
            }
        }
    }

    Ok(())
}

/// Loads the secret key from disk (or prompts interactively) and unlocks the vault with
/// persistent brute-force throttling.
pub fn unlock_vault_interactive(
    vault_path: &Path,
    key_file: Option<&Path>,
) -> Result<UnlockedVault, VaultError> {
    let mut bf_guard = BruteForceGuard::load_for_vault(vault_path)?;
    bf_guard.check_allowed()?;

    let vault_file = load_vault_file(vault_path)?;
    let secret_key = if let Some((usb_meta, usb_sk)) =
        vault_core::scan_for_matching_usb_key(&vault_file.header.vault_id)
    {
        eprintln!(
            "[USB-KEY] Hardware key detected: {} ({})",
            usb_meta.drive_root.display(),
            usb_meta.label
        );
        usb_sk
    } else {
        load_or_prompt_secret_key(key_file)?
    };
    let master_pw = prompt_master_password("Master Password: ")?;

    match UnlockedVault::open(&vault_file, &master_pw, &secret_key) {
        Ok(unlocked) => {
            bf_guard.record_success()?;
            Ok(unlocked)
        }
        Err(VaultError::AuthenticationFailed) => {
            let delay = bf_guard.record_failure()?;
            if delay > 0 {
                eprintln!(
                    "Authentication failed (attempt {}). Next attempt delayed by {delay}s.",
                    bf_guard.failed_attempts()
                );
            }
            Err(VaultError::AuthenticationFailed)
        }
        Err(other) => Err(other),
    }
}

pub fn load_or_prompt_secret_key(key_file: Option<&Path>) -> Result<SecretKey, VaultError> {
    if let Some(path) = key_file {
        if path.exists() {
            return load_secret_key_file(path);
        }
    }
    prompt_secret_key()
}

pub fn print_entry_list(entries: &[VaultEntry]) {
    if entries.is_empty() {
        println!("(no entries)");
        return;
    }
    println!("{:<10} {:<3} {:<24} {:<24} {:<6} TAGS", "ID", "FAV", "TITLE", "USERNAME", "TOTP");
    println!("{}", "-".repeat(80));
    for e in entries {
        let fav = if e.favorite { "*" } else { "" };
        let totp = if e.totp_secret.is_some() { "yes" } else { "-" };
        println!(
            "{:<10} {:<3} {:<24} {:<24} {:<6} {}",
            e.short_id(),
            fav,
            truncate(&e.title, 23),
            truncate(&e.username, 23),
            totp,
            e.tags.join(",")
        );
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
