use std::io::{self, BufRead, IsTerminal, Write};

use vault_core::{MasterPassword, RecoveryCode, SecretKey, VaultError};
use zeroize::Zeroizing;

/// Reads a line from stdin (trimmed of trailing newline) into a `Zeroizing<String>`.
pub fn read_line_zeroizing() -> io::Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(String::new());
    io::stdin().lock().read_line(&mut buf)?;
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
    Ok(buf)
}

/// Prompts for a secret without echo when attached to a TTY, or reads a line from stdin
/// when piped (used for non-interactive automation/tests without passing secrets in argv).
pub fn prompt_secret(prompt: &str) -> io::Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        let s = rpassword::prompt_password(prompt)?;
        Ok(Zeroizing::new(s))
    } else {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        read_line_zeroizing()
    }
}

/// Prompts for a non-secret text input line.
pub fn prompt_text(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Prompts for a new master password with confirmation (compared in constant time).
pub fn prompt_new_master_password(label: &str) -> Result<MasterPassword, VaultError> {
    let first = prompt_secret(&format!("{label}: "))?;
    let second = prompt_secret(&format!("Confirm {label}: "))?;
    let pw1 = MasterPassword::new(first.as_str().to_owned());
    let pw2 = MasterPassword::new(second.as_str().to_owned());
    if !pw1.ct_eq(&pw2) {
        return Err(VaultError::WeakMasterPassword(
            "password confirmation did not match".to_owned(),
        ));
    }
    Ok(pw1)
}

/// Prompts for an existing master password.
pub fn prompt_master_password(prompt: &str) -> Result<MasterPassword, VaultError> {
    let raw = prompt_secret(prompt)?;
    Ok(MasterPassword::new(raw.as_str().to_owned()))
}

/// Prompts interactively for the 128-bit Secret Key if no key file is provided/found.
pub fn prompt_secret_key() -> Result<SecretKey, VaultError> {
    let raw = prompt_secret("128-bit Secret Key (AEGIS-...): ")?;
    SecretKey::parse_formatted(&raw)
}

/// Prompts interactively for a one-time printable Recovery Code.
pub fn prompt_recovery_code() -> Result<RecoveryCode, VaultError> {
    let raw = prompt_secret("One-time Recovery Code (RCV-...): ")?;
    RecoveryCode::parse_formatted(&raw)
}

/// Performs mandatory DOUBLE confirmation before a plaintext export.
pub fn confirm_plaintext_export() -> io::Result<bool> {
    eprintln!();
    eprintln!("==================================================================");
    eprintln!("WARNING: PLAINTEXT EXPORT DISABLES ALL ENCRYPTION PROTECTION!");
    eprintln!("Anyone with read access to the exported file can read ALL secrets.");
    eprintln!("Strongly prefer encrypted export (`aegis-vault export -o out.aegis`).");
    eprintln!("==================================================================");
    eprintln!();

    let step1 = prompt_text("Confirmation 1/2 — Type exactly `EXPORT PLAINTEXT` to continue: ")?;
    if step1.trim() != "EXPORT PLAINTEXT" {
        return Ok(false);
    }

    let step2 = prompt_text("Confirmation 2/2 — Type exactly `I ACCEPT THE RISK` to write unencrypted secrets: ")?;
    Ok(step2.trim() == "I ACCEPT THE RISK")
}

/// Explicit opt-in confirmation before making any network request to Have I Been Pwned.
pub fn confirm_hibp_breach_check(entry_count: usize) -> io::Result<bool> {
    eprintln!();
    eprintln!("==================================================================");
    eprintln!("OPTIONAL ONLINE BREACH CHECK (Have I Been Pwned — k-Anonymity)");
    eprintln!("- By default, Aegis Vault NEVER accesses the network.");
    eprintln!("- If you consent, ONLY the first 5 hex characters of each password's");
    eprintln!("  SHA-1 hash will be sent over TLS (rustls) to api.pwnedpasswords.com");
    eprintln!("  with `Add-Padding: true`. Plaintext passwords NEVER leave your device.");
    eprintln!("- Entries to check: {entry_count}");
    eprintln!("==================================================================");
    let answer = prompt_text("Type `YES` to consent to this online k-Anonymity check: ")?;
    Ok(answer.trim() == "YES")
}
