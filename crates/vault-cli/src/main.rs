//! Aegis Vault CLI & TUI entrypoint.
//!
//! `unsafe` code is strictly forbidden in this crate.

#![forbid(unsafe_code)]
#![deny(warnings)]

mod hibp;
mod prompt;
mod session;
mod tui;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use vault_core::audit::DEFAULT_MAX_PASSWORD_AGE_DAYS;
use vault_core::model::current_unix_timestamp;
use vault_core::{
    audit_vault, generate_diceware_passphrase, generate_password, generate_totp_code, import_csv,
    load_secret_key_file, load_vault_file, save_secret_key_file, save_vault_atomic,
    validate_totp_secret, BruteForceGuard, CsvImportFormat, GeneratorOptions, KdfParams,
    PlaintextExportEntry, UnlockedVault, VaultEntry, VaultError,
};
use vault_os::{
    clear_clipboard, disable_core_dumps, install_secure_panic_hook, ClipboardGuard,
    DEFAULT_CLIPBOARD_CLEAR_SECS,
};
use zeroize::Zeroizing;

use crate::hibp::check_vault_breaches;
use crate::prompt::{
    confirm_hibp_breach_check, confirm_plaintext_export, prompt_master_password,
    prompt_new_master_password, prompt_recovery_code, prompt_secret,
};
use crate::session::{
    load_or_prompt_secret_key, print_entry_list, run_interactive_session, unlock_vault_interactive,
};

#[derive(Parser)]
#[command(
    name = "aegis-vault",
    version,
    about = "Local, offline-first Zero-Knowledge Password Manager (Argon2id + XChaCha20-Poly1305)"
)]
struct Cli {
    /// Path to the encrypted vault file.
    #[arg(long, global = true, env = "AEGIS_VAULT_PATH")]
    vault: Option<PathBuf>,

    /// Path to the separate 128-bit Secret Key file (keep separate from vault backups).
    #[arg(long, global = true, env = "AEGIS_SECRET_KEY_PATH")]
    key_file: Option<PathBuf>,

    /// Subcommand to run. Omit to launch the interactive TUI (or first-run setup wizard).
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ImportFormatArg {
    Auto,
    Encrypted,
    Bitwarden,
    Keepass,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new encrypted vault, calibrating Argon2id on this machine.
    Init {
        /// Skip benchmarking and use the enforced minimum KDF floor (64 MiB, 3 iterations, 4 lanes).
        #[arg(long)]
        min_kdf: bool,

        /// Do not generate a one-time printable Recovery Code.
        #[arg(long)]
        no_recovery: bool,
    },

    /// Add a new entry to the vault (entry password is read without echo or generated).
    Add {
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Prompt securely (without echo) for a Base32 TOTP secret (never passed via argv).
        #[arg(long)]
        with_totp: bool,
        #[arg(long)]
        favorite: bool,
        /// Auto-generate a 24-character CSPRNG password instead of prompting.
        #[arg(long)]
        generate: bool,
    },

    /// Retrieve an entry by title or ID prefix (password masked by default).
    Get {
        selector: String,
        /// Reveal plaintext password on stdout (off by default).
        #[arg(long)]
        reveal: bool,
        /// Copy password to clipboard (auto-clears after 15s, excluded from Windows history/cloud).
        #[arg(long)]
        copy: bool,
        /// Display current RFC 6238 TOTP code if configured.
        #[arg(long)]
        totp: bool,
        /// Show password history count and timestamps.
        #[arg(long)]
        history: bool,
    },

    /// List and filter vault entries (never outputs passwords).
    List {
        #[arg(long, default_value = "")]
        search: String,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        favorites: bool,
    },

    /// Update an existing entry's fields (previous password is preserved encrypted in history).
    Edit {
        selector: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        favorite: Option<bool>,
        /// Prompt to update the entry password (or combine with --generate).
        #[arg(long)]
        update_password: bool,
        #[arg(long)]
        generate: bool,
    },

    /// Delete an entry by title or ID prefix.
    Delete {
        selector: String,
    },

    /// Generate a CSPRNG password (12–128 chars) or EFF Large Wordlist Diceware passphrase.
    Gen {
        #[arg(long, default_value_t = 24)]
        length: usize,
        #[arg(long)]
        no_lower: bool,
        #[arg(long)]
        no_upper: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
        /// Generate a Diceware passphrase from the official EFF Large Wordlist.
        #[arg(long)]
        diceware: bool,
        /// Number of Diceware words (5–24, default 6).
        #[arg(long, default_value_t = 6)]
        words: usize,
        /// Separator between Diceware words.
        #[arg(long, default_value = "-")]
        separator: String,
        /// Copy generated secret to clipboard (15s auto-clear).
        #[arg(long)]
        copy: bool,
    },

    /// Generate the current RFC 6238 TOTP code for an entry.
    Totp {
        selector: String,
    },

    /// Audit vault for weak, duplicate, and old passwords (offline by default).
    Audit {
        #[arg(long, default_value_t = DEFAULT_MAX_PASSWORD_AGE_DAYS)]
        max_age_days: u64,
        /// Opt-in online Have I Been Pwned k-Anonymity check (requires explicit confirmation).
        #[arg(long)]
        breach_check: bool,
    },

    /// Change the Master Password WITHOUT re-encrypting vault entries.
    ChangeMaster {
        /// Skip benchmarking and keep enforced minimum KDF floor (64 MiB, 3, 4).
        #[arg(long)]
        min_kdf: bool,
    },

    /// Rotate the 256-bit Vault Key and re-encrypt all entries.
    RotateKey {
        /// Generate a new one-time printable Recovery Code after rotation.
        #[arg(long)]
        new_recovery: bool,
    },

    /// Recover vault access using the one-time printable Recovery Code (consumes the code).
    Recover {
        #[arg(long)]
        min_kdf: bool,
    },

    /// Export the vault (encrypted by default; plaintext requires --plaintext and double confirmation).
    Export {
        #[arg(short, long)]
        output: PathBuf,
        /// Output path for the export archive's 128-bit Secret Key (encrypted export only).
        #[arg(long)]
        export_key_out: Option<PathBuf>,
        /// Export unencrypted JSON (requires prominent warning + double confirmation).
        #[arg(long)]
        plaintext: bool,
        #[arg(long)]
        min_kdf: bool,
    },

    /// Import entries from an encrypted export or Bitwarden/KeePass CSV file.
    Import {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(long, value_enum, default_value_t = ImportFormatArg::Auto)]
        format: ImportFormatArg,
        /// Path to the export Secret Key file when importing an encrypted archive.
        #[arg(long)]
        import_key_file: Option<PathBuf>,
    },

    /// Unlock the vault into locked RAM and enter an interactive session with auto-lock.
    Unlock {
        /// Override inactivity auto-lock duration in seconds (default: vault setting = 120s).
        #[arg(long)]
        auto_lock_secs: Option<u64>,
    },

    /// Immediately clear the clipboard and confirm locked zero-knowledge state.
    Lock,

    /// Launch the interactive keyboard-driven TUI (ratatui + crossterm).
    Tui,
}

fn default_vault_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(portable) = vault_core::detect_portable_mode(&exe) {
            return portable.vault_path;
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata)
            .join("aegis-vault")
            .join("vault.aegis");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".aegis-vault")
            .join("vault.aegis");
    }
    PathBuf::from("vault.aegis")
}

fn default_key_path(vault_path: &Path) -> PathBuf {
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join("vault.key")
}

fn main() -> ExitCode {
    install_secure_panic_hook();

    if let Err(err) = disable_core_dumps() {
        eprintln!("[SECURITY WARNING] {err}");
    }

    let cli = Cli::parse();
    let vault_path = cli.vault.unwrap_or_else(default_vault_path);
    let key_path = cli.key_file.unwrap_or_else(|| default_key_path(&vault_path));

    let is_zero_arg = cli.command.is_none();
    let res = match cli.command {
        Some(cmd) => dispatch(cmd, &vault_path, &key_path),
        None => run_default_launch(&vault_path, &key_path),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            if is_zero_arg {
                let _ = prompt::prompt_text("\nPress Enter to exit...");
            }
            ExitCode::FAILURE
        }
    }
}

/// Zero-argument smart entrypoint (ideal for double-clicking `aegis-vault.exe` on Windows 11):
/// - If no vault exists yet, runs a guided interactive setup wizard and opens the TUI.
/// - If a vault already exists, launches the interactive TUI directly.
fn run_default_launch(vault_path: &Path, key_path: &Path) -> Result<(), VaultError> {
    if !vault_path.exists() {
        println!("==================================================================");
        println!("  Welcome to Aegis Vault — Offline Zero-Knowledge Password Manager");
        println!("==================================================================");
        println!("No vault found yet. Let's create your encrypted local vault!");
        println!();
        println!("  Vault location:      {}", vault_path.display());
        println!("  128-bit Secret Key:  {}", key_path.display());
        println!();
        let suggest = prompt::prompt_text(
            "Would you like a suggested 6-word EFF Diceware Master Passphrase? [y/N]: ",
        )?;
        if matches!(suggest.trim().to_lowercase().as_str(), "y" | "yes") {
            let suggestion = generate_diceware_passphrase(6, "-")?;
            println!();
            println!("  Suggested Master Passphrase (write it down safely):");
            println!("    {}", suggestion.as_str());
            println!();
        }

        dispatch(
            Commands::Init {
                min_kdf: false,
                no_recovery: false,
            },
            vault_path,
            key_path,
        )?;
        println!();
        let _ = prompt::prompt_text(
            "IMPORTANT: Save your Secret Key & Recovery Code above, then press Enter to open Aegis Vault...",
        )?;
    }

    tui::run_tui(vault_path, Some(key_path))
}

#[allow(clippy::too_many_lines)]
fn dispatch(cmd: Commands, vault_path: &Path, key_path: &Path) -> Result<(), VaultError> {
    match cmd {
        Commands::Init {
            min_kdf,
            no_recovery,
        } => {
            if vault_path.exists() {
                return Err(VaultError::InvalidFormat(format!(
                    "vault already exists at `{}` — refusing to overwrite",
                    vault_path.display()
                )));
            }
            let master_pw = prompt_new_master_password("Master Password (min 14 chars, zxcvbn 4/4)")?;
            let kdf_params = if min_kdf {
                KdfParams::minimum()
            } else {
                eprintln!("Calibrating Argon2id on this machine (target 0.5–1.0 s)...");
                KdfParams::calibrate()?
            };

            let (unlocked, secret_key, recovery_code, vault_file) =
                UnlockedVault::create(&master_pw, kdf_params, !no_recovery)?;

            for w in unlocked.lock_warnings() {
                eprintln!("[SECURITY WARNING] {w}");
            }

            save_vault_atomic(vault_path, &vault_file)?;
            save_secret_key_file(key_path, &secret_key)?;

            println!("Vault initialized successfully!");
            println!("  Vault path:  {}", vault_path.display());
            println!("  Key file:    {}", key_path.display());
            println!(
                "  Argon2id:    {} KiB RAM, {} iterations, {} lanes",
                kdf_params.memory_kib, kdf_params.iterations, kdf_params.parallelism
            );
            println!();
            println!("=== 128-BIT SECRET KEY (store separately from vault backups!) ===");
            println!("  {}", secret_key.to_formatted().as_str());
            if let Some(code) = recovery_code {
                println!();
                println!("=== ONE-TIME PRINTABLE RECOVERY CODE (print & store offline!) ===");
                println!("  {}", code.to_formatted().as_str());
            }
            Ok(())
        }

        Commands::Add {
            title,
            username,
            url,
            notes,
            tags,
            with_totp,
            favorite,
            generate,
        } => {
            let mut unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            for w in unlocked.lock_warnings() {
                eprintln!("[SECURITY WARNING] {w}");
            }
            let password = if generate {
                generate_password(GeneratorOptions::default())?
            } else {
                prompt_secret("Entry Password: ")?
            };
            let totp_secret = if with_totp {
                let sec = prompt_secret("TOTP Base32 Secret: ")?;
                validate_totp_secret(&sec)?;
                Some(sec.as_str().to_owned())
            } else {
                None
            };
            let mut entry = VaultEntry::new(title, username, password.as_str().to_owned())?;
            entry.url = url;
            entry.notes = notes;
            entry.tags = tags;
            entry.totp_secret = totp_secret;
            entry.favorite = favorite;

            let id_short = entry.short_id();
            let title_disp = entry.title.clone();
            unlocked.payload_mut().add_entry(entry)?;
            let sealed = unlocked.seal()?;
            save_vault_atomic(vault_path, &sealed)?;
            println!("Entry `{title_disp}` [{id_short}] added and vault saved atomically.");
            Ok(())
        }

        Commands::Get {
            selector,
            reveal,
            copy,
            totp,
            history,
        } => {
            let unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            let entry = unlocked
                .payload()
                .find_entry(&selector)
                .ok_or(VaultError::EntryNotFound)?;

            println!("ID:       {}", entry.id_hex());
            println!("Title:    {}", entry.title);
            println!("Username: {}", entry.username);
            if reveal {
                println!("Password: {}", entry.password);
            } else {
                println!("Password: •••••••••••• (masked; pass --reveal or --copy)");
            }
            if let Some(url) = &entry.url {
                println!("URL:      {url}");
            }
            if !entry.tags.is_empty() {
                println!("Tags:     {}", entry.tags.join(", "));
            }
            if let Some(notes) = &entry.notes {
                println!("Notes:    {notes}");
            }
            if totp {
                if let Some(secret) = &entry.totp_secret {
                    let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
                    let (code, rem) = generate_totp_code(secret, now)?;
                    println!("TOTP:     {} ({rem}s remaining)", code.as_str());
                } else {
                    println!("TOTP:     (not configured)");
                }
            }
            if history {
                println!("History:  {} previous password(s)", entry.history.len());
                for (i, h) in entry.history.iter().enumerate() {
                    if reveal {
                        println!("  [{}] changed_at={} password={}", i + 1, h.changed_at, h.password);
                    } else {
                        println!("  [{}] changed_at={} password=••••••••••••", i + 1, h.changed_at);
                    }
                }
            }
            if copy {
                let sec = Zeroizing::new(entry.password.clone());
                let _guard = ClipboardGuard::copy_secret(
                    &sec,
                    Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
                )?;
                println!(
                    "Password copied to clipboard. Waiting {DEFAULT_CLIPBOARD_CLEAR_SECS}s to auto-clear safely..."
                );
                std::thread::sleep(Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS + 1));
            }
            Ok(())
        }

        Commands::List {
            search,
            tag,
            favorites,
        } => {
            let unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            let entries: Vec<VaultEntry> = unlocked
                .payload()
                .search(&search, tag.as_deref(), favorites)
                .into_iter()
                .cloned()
                .collect();
            print_entry_list(&entries);
            Ok(())
        }

        Commands::Edit {
            selector,
            title,
            username,
            url,
            notes,
            favorite,
            update_password,
            generate,
        } => {
            let mut unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            let new_pw = if update_password || generate {
                Some(if generate {
                    generate_password(GeneratorOptions::default())?
                } else {
                    prompt_secret("New Entry Password: ")?
                })
            } else {
                None
            };

            let entry = unlocked
                .payload_mut()
                .find_entry_mut(&selector)
                .ok_or(VaultError::EntryNotFound)?;
            if let Some(t) = title {
                entry.title = t;
            }
            if let Some(u) = username {
                entry.username = u;
            }
            if let Some(u) = url {
                entry.url = Some(u);
            }
            if let Some(n) = notes {
                entry.notes = Some(n);
            }
            if let Some(f) = favorite {
                entry.favorite = f;
            }
            if let Some(pw) = new_pw {
                entry.set_password(pw.as_str().to_owned());
            }
            entry.updated_at = current_unix_timestamp();

            let sealed = unlocked.seal()?;
            save_vault_atomic(vault_path, &sealed)?;
            println!("Entry updated and vault saved atomically.");
            Ok(())
        }

        Commands::Delete { selector } => {
            let mut unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            unlocked.payload_mut().delete_entry(&selector)?;
            let sealed = unlocked.seal()?;
            save_vault_atomic(vault_path, &sealed)?;
            println!("Entry deleted and vault saved atomically.");
            Ok(())
        }

        Commands::Gen {
            length,
            no_lower,
            no_upper,
            no_digits,
            no_symbols,
            diceware,
            words,
            separator,
            copy,
        } => {
            let generated = if diceware {
                generate_diceware_passphrase(words, &separator)?
            } else {
                generate_password(GeneratorOptions {
                    length,
                    lowercase: !no_lower,
                    uppercase: !no_upper,
                    digits: !no_digits,
                    symbols: !no_symbols,
                })?
            };
            if copy {
                let _guard = ClipboardGuard::copy_secret(
                    &generated,
                    Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
                )?;
                println!(
                    "Generated secret copied to clipboard (auto-clear in {DEFAULT_CLIPBOARD_CLEAR_SECS}s)."
                );
                std::thread::sleep(Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS + 1));
            } else {
                println!("{}", generated.as_str());
            }
            Ok(())
        }

        Commands::Totp { selector } => {
            let unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            let entry = unlocked
                .payload()
                .find_entry(&selector)
                .ok_or(VaultError::EntryNotFound)?;
            let secret = entry
                .totp_secret
                .as_deref()
                .ok_or_else(|| VaultError::TotpError("entry has no TOTP secret".to_owned()))?;
            let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
            let (code, rem) = generate_totp_code(secret, now)?;
            println!("{} TOTP: {} ({rem}s remaining)", entry.title, code.as_str());
            Ok(())
        }

        Commands::Audit {
            max_age_days,
            breach_check,
        } => {
            let unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            let report = audit_vault(unlocked.payload(), max_age_days)?;
            println!("=== Offline Vault Security Audit ===");
            println!("Total entries:         {}", report.total_entries);
            println!("Weak passwords:        {}", report.weak_entries.len());
            for w in &report.weak_entries {
                println!(
                    "  - [{}] {} (zxcvbn {}/4, length {})",
                    w.entry_id, w.title, w.score, w.length
                );
            }
            println!("Duplicate groups:      {}", report.duplicate_groups.len());
            for g in &report.duplicate_groups {
                println!("  - Reused across: {}", g.titles.join(", "));
            }
            println!(
                "Old passwords (>{max_age_days}d): {}",
                report.old_entries.len()
            );
            for o in &report.old_entries {
                println!("  - [{}] {} ({} days old)", o.entry_id, o.title, o.age_days);
            }

            if breach_check {
                if confirm_hibp_breach_check(unlocked.payload().entries.len())? {
                    match check_vault_breaches(unlocked.payload()) {
                        Ok(findings) => {
                            println!();
                            println!("=== HIBP k-Anonymity Breach Check Results ===");
                            if findings.is_empty() {
                                println!("No passwords matched known HIBP breaches.");
                            } else {
                                for f in findings {
                                    println!(
                                        "  - [BREACHED] [{}] {} (seen {} times in breaches)",
                                        f.entry_id, f.title, f.breach_count
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("Breach check failed: {e}");
                        }
                    }
                } else {
                    println!("Breach check cancelled (no network request made).");
                }
            }
            Ok(())
        }

        Commands::ChangeMaster { min_kdf } => {
            let mut bf = BruteForceGuard::load_for_vault(vault_path)?;
            bf.check_allowed()?;

            let vault_file = load_vault_file(vault_path)?;
            let secret_key = load_or_prompt_secret_key(Some(key_path))?;
            let current_pw = prompt_master_password("Current Master Password: ")?;
            let new_pw = prompt_new_master_password("New Master Password (min 14 chars, zxcvbn 4/4)")?;
            let kdf_params = if min_kdf {
                KdfParams::minimum()
            } else {
                KdfParams::calibrate()?
            };

            match UnlockedVault::change_master_password(
                &vault_file,
                &current_pw,
                &new_pw,
                &secret_key,
                kdf_params,
            ) {
                Ok(updated) => {
                    bf.record_success()?;
                    save_vault_atomic(vault_path, &updated)?;
                    println!(
                        "Master Password changed successfully (Vault Key re-wrapped without re-encrypting payload entries)."
                    );
                    Ok(())
                }
                Err(VaultError::AuthenticationFailed) => {
                    let _ = bf.record_failure();
                    Err(VaultError::AuthenticationFailed)
                }
                Err(e) => Err(e),
            }
        }

        Commands::RotateKey { new_recovery } => {
            let mut bf = BruteForceGuard::load_for_vault(vault_path)?;
            bf.check_allowed()?;

            let vault_file = load_vault_file(vault_path)?;
            let secret_key = load_or_prompt_secret_key(Some(key_path))?;
            let master_pw = prompt_master_password("Master Password: ")?;

            let mut unlocked = match UnlockedVault::open(&vault_file, &master_pw, &secret_key) {
                Ok(u) => {
                    bf.record_success()?;
                    u
                }
                Err(VaultError::AuthenticationFailed) => {
                    let _ = bf.record_failure();
                    return Err(VaultError::AuthenticationFailed);
                }
                Err(e) => return Err(e),
            };

            let (rotated_file, maybe_recovery) =
                unlocked.rotate_vault_key(&master_pw, &secret_key, new_recovery)?;
            save_vault_atomic(vault_path, &rotated_file)?;
            println!(
                "Vault Key rotated successfully (key generation: {}).",
                rotated_file.header.key_generation
            );
            if let Some(code) = maybe_recovery {
                println!("=== NEW ONE-TIME RECOVERY CODE ===");
                println!("  {}", code.to_formatted().as_str());
            }
            Ok(())
        }

        Commands::Recover { min_kdf } => {
            let mut bf = BruteForceGuard::load_for_vault(vault_path)?;
            bf.check_allowed()?;

            let vault_file = load_vault_file(vault_path)?;
            let secret_key = load_or_prompt_secret_key(Some(key_path))?;
            let recovery_code = prompt_recovery_code()?;
            let new_pw =
                prompt_new_master_password("New Master Password (min 14 chars, zxcvbn 4/4)")?;
            let kdf_params = if min_kdf {
                KdfParams::minimum()
            } else {
                KdfParams::calibrate()?
            };

            match UnlockedVault::recover_with_code(
                &vault_file,
                &recovery_code,
                &new_pw,
                &secret_key,
                kdf_params,
            ) {
                Ok((_unlocked, updated_file)) => {
                    bf.record_success()?;
                    save_vault_atomic(vault_path, &updated_file)?;
                    println!("Vault recovered! Master Password updated and one-time Recovery Code permanently consumed.");
                    Ok(())
                }
                Err(VaultError::AuthenticationFailed) => {
                    let _ = bf.record_failure();
                    Err(VaultError::AuthenticationFailed)
                }
                Err(e) => Err(e),
            }
        }

        Commands::Export {
            output,
            export_key_out,
            plaintext,
            min_kdf,
        } => {
            let unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            if plaintext {
                if !confirm_plaintext_export()? {
                    println!("Plaintext export aborted.");
                    return Ok(());
                }
                let records: Vec<PlaintextExportEntry<'_>> = unlocked
                    .payload()
                    .entries
                    .iter()
                    .map(PlaintextExportEntry::from)
                    .collect();
                let json = Zeroizing::new(
                    serde_json::to_vec_pretty(&records)
                        .map_err(|_| VaultError::SerializationFailed)?,
                );
                vault_core::storage::write_atomic_with_backup(&output, json.as_slice(), false)?;
                println!(
                    "Plaintext JSON exported to `{}` (owner-only permissions). Delete securely after use!",
                    output.display()
                );
            } else {
                let export_pw =
                    prompt_new_master_password("Export Archive Password (min 14 chars, zxcvbn 4/4)")?;
                let kdf_params = if min_kdf {
                    KdfParams::minimum()
                } else {
                    KdfParams::calibrate()?
                };
                let (export_file, export_secret_key) =
                    unlocked.export_encrypted(&export_pw, kdf_params)?;
                save_vault_atomic(&output, &export_file)?;

                let key_out = export_key_out.unwrap_or_else(|| {
                    let mut os = output.as_os_str().to_os_string();
                    os.push(".key");
                    PathBuf::from(os)
                });
                save_secret_key_file(&key_out, &export_secret_key)?;
                println!("Encrypted export written to `{}`.", output.display());
                println!("Export Secret Key written to `{}`.", key_out.display());
            }
            Ok(())
        }

        Commands::Import {
            input,
            format,
            import_key_file,
        } => {
            let mut unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            let count = match format {
                ImportFormatArg::Encrypted => {
                    let export_file = load_vault_file(&input)?;
                    let import_key = if let Some(ref kf) = import_key_file {
                        load_secret_key_file(kf)?
                    } else {
                        let mut default_kf = input.as_os_str().to_os_string();
                        default_kf.push(".key");
                        load_or_prompt_secret_key(Some(Path::new(&default_kf)))?
                    };
                    let export_pw = prompt_master_password("Encrypted Export Password: ")?;
                    unlocked.import_encrypted(&export_file, &export_pw, &import_key)?
                }
                csv_fmt => {
                    const MAX_CSV_FILE_BYTES: u64 = 32 * 1024 * 1024;
                    let meta = std::fs::metadata(&input)?;
                    if meta.len() > MAX_CSV_FILE_BYTES {
                        return Err(VaultError::SizeLimitExceeded(
                            "CSV file exceeds 32 MiB limit".to_owned(),
                        ));
                    }
                    let bytes = std::fs::read(&input)?;
                    let fmt = match csv_fmt {
                        ImportFormatArg::Bitwarden => CsvImportFormat::Bitwarden,
                        ImportFormatArg::Keepass => CsvImportFormat::KeePass,
                        ImportFormatArg::Auto => CsvImportFormat::Auto,
                        ImportFormatArg::Encrypted => unreachable!(),
                    };
                    let imported = import_csv(&bytes, fmt)?;
                    let n = imported.len();
                    for entry in imported {
                        unlocked.payload_mut().add_entry(entry)?;
                    }
                    n
                }
            };

            let sealed = unlocked.seal()?;
            save_vault_atomic(vault_path, &sealed)?;
            println!("Imported {count} entry/entries and saved vault atomically.");
            Ok(())
        }

        Commands::Unlock { auto_lock_secs } => {
            let unlocked = unlock_vault_interactive(vault_path, Some(key_path))?;
            for w in unlocked.lock_warnings() {
                eprintln!("[SECURITY WARNING] {w}");
            }
            run_interactive_session(vault_path, Some(key_path), unlocked, auto_lock_secs)
        }

        Commands::Lock => {
            match clear_clipboard() {
                Ok(()) => println!("Clipboard cleared."),
                Err(_) => println!("Clipboard not active in this environment."),
            }
            println!(
                "Vault state: LOCKED (zero-knowledge: no plaintext keys are stored on disk)."
            );
            Ok(())
        }

        Commands::Tui => tui::run_tui(vault_path, Some(key_path)),
    }
}
