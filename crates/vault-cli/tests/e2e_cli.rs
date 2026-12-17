#![allow(clippy::expect_used, clippy::unwrap_used, clippy::too_many_lines)]

use std::io::Write;
use std::process::{Command, Stdio};

const PW_1: &str = "K7!mQ9#vR2$xT8&nL4@wP6^zJ3";
const PW_2: &str = "M4$qW8!bN2#kV7&cX5@fH9^rT6";
const EXPORT_PW: &str = "Z8@rN3!pL6#vC9$xW2&bM5^tK4";

fn run_cli(args: &[&str], stdin_data: &str) -> (bool, String, String) {
    let bin = env!("CARGO_BIN_EXE_aegis-vault");
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aegis-vault");

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_data.as_bytes())
            .expect("write stdin");
    }

    let output = child.wait_with_output().expect("wait output");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn full_end_to_end_cli_lifecycle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = dir.path().join("main.aegis");
    let key = dir.path().join("main.key");
    let export_vault = dir.path().join("export.aegis");
    let export_key = dir.path().join("export.aegis.key");
    let imported_vault = dir.path().join("restored.aegis");
    let imported_key = dir.path().join("restored.key");

    let v_str = vault.to_str().expect("utf8");
    let k_str = key.to_str().expect("utf8");
    let exp_str = export_vault.to_str().expect("utf8");
    let exp_k_str = export_key.to_str().expect("utf8");
    let restored_vault_str = imported_vault.to_str().expect("utf8");
    let restored_key_str = imported_key.to_str().expect("utf8");

    // 1. Init vault (using enforced minimum 64 MiB / 3 / 4 KDF floor for deterministic CI speed)
    let (ok, out, err) = run_cli(
        &["--vault", v_str, "--key-file", k_str, "init", "--min-kdf"],
        &format!("{PW_1}\n{PW_1}\n"),
    );
    assert!(ok, "init failed: {err}");
    assert!(out.contains("Vault initialized successfully!"));
    assert!(out.contains("AEGIS-"));
    assert!(out.contains("RCV-"));

    // 2. Add two entries (one with explicit password + TOTP, one auto-generated)
    let (ok, out, err) = run_cli(
        &[
            "--vault",
            v_str,
            "--key-file",
            k_str,
            "add",
            "--title",
            "GitHub",
            "--username",
            "alice@example.com",
            "--url",
            "https://github.com",
            "--tags",
            "dev,work",
            "--with-totp",
            "--favorite",
        ],
        &format!("{PW_1}\nInitial!GitHub#Pass2026\nJBSWY3DPEHPK3PXP\n"),
    );
    assert!(ok, "add GitHub failed: {err}");
    assert!(out.contains("Entry `GitHub`"));

    let (ok, _, err) = run_cli(
        &[
            "--vault",
            v_str,
            "--key-file",
            k_str,
            "add",
            "--title",
            "Email",
            "--username",
            "alice@mail.example",
            "--generate",
        ],
        &format!("{PW_1}\n"),
    );
    assert!(ok, "add Email failed: {err}");

    // 3. Get entry — verify password is MASKED by default, then revealed with --reveal
    let (ok, out, err) = run_cli(
        &["--vault", v_str, "--key-file", k_str, "get", "GitHub", "--totp"],
        &format!("{PW_1}\n"),
    );
    assert!(ok, "get masked failed: {err}");
    assert!(out.contains("••••••••••••"));
    assert!(!out.contains("Initial!GitHub#Pass2026"));
    assert!(out.contains("TOTP:"));

    let (ok, out, err) = run_cli(
        &[
            "--vault", v_str, "--key-file", k_str, "get", "GitHub", "--reveal",
        ],
        &format!("{PW_1}\n"),
    );
    assert!(ok, "get reveal failed: {err}");
    assert!(out.contains("Initial!GitHub#Pass2026"));

    // 4. Lock -> Unlock interactive session (verify lock clears keys & requires unlock again)
    let (ok, out, err) = run_cli(&["--vault", v_str, "--key-file", k_str, "lock"], "");
    assert!(ok, "lock failed: {err}");
    assert!(out.contains("LOCKED"));

    let session_script = format!(
        "{PW_1}\nstatus\nlock\nstatus\nget GitHub\nunlock\n{PW_1}\nget GitHub --reveal\nquit\n"
    );
    let (ok, out, err) = run_cli(
        &["--vault", v_str, "--key-file", k_str, "unlock"],
        &session_script,
    );
    assert!(ok, "unlock session failed: {err}");
    assert!(out.contains("State: UNLOCKED | Entries: 2"));
    assert!(out.contains("Vault LOCKED. VaultKey and decrypted entries zeroized from memory."));
    assert!(out.contains("State: LOCKED"));
    assert!(err.contains("Vault is locked. Run `unlock` first."));
    assert!(out.contains("Initial!GitHub#Pass2026"));

    // 5. Edit entry password -> verify old password retained in encrypted history
    let (ok, _, err) = run_cli(
        &[
            "--vault",
            v_str,
            "--key-file",
            k_str,
            "edit",
            "GitHub",
            "--update-password",
        ],
        &format!("{PW_1}\nUpdated!GitHub#Pass2026\n"),
    );
    assert!(ok, "edit failed: {err}");

    let (ok, out, err) = run_cli(
        &[
            "--vault",
            v_str,
            "--key-file",
            k_str,
            "get",
            "GitHub",
            "--reveal",
            "--history",
        ],
        &format!("{PW_1}\n"),
    );
    assert!(ok, "get history failed: {err}");
    assert!(out.contains("Updated!GitHub#Pass2026"));
    assert!(out.contains("History:  1 previous password(s)"));
    assert!(out.contains("Initial!GitHub#Pass2026"));

    // 6. Change master password (without re-encrypting payload)
    let (ok, out, err) = run_cli(
        &[
            "--vault",
            v_str,
            "--key-file",
            k_str,
            "change-master",
            "--min-kdf",
        ],
        &format!("{PW_1}\n{PW_2}\n{PW_2}\n"),
    );
    assert!(ok, "change-master failed: {err}");
    assert!(out.contains("Master Password changed successfully"));

    // Old password must now fail
    let (ok_old, _, _) = run_cli(
        &["--vault", v_str, "--key-file", k_str, "list"],
        &format!("{PW_1}\n"),
    );
    assert!(!ok_old, "old master password must be rejected");

    // 7. Encrypted Export -> Init fresh vault -> Encrypted Import -> verify identical!
    let (ok, _, err) = run_cli(
        &[
            "--vault",
            v_str,
            "--key-file",
            k_str,
            "export",
            "-o",
            exp_str,
            "--export-key-out",
            exp_k_str,
            "--min-kdf",
        ],
        &format!("{PW_2}\n{EXPORT_PW}\n{EXPORT_PW}\n"),
    );
    assert!(ok, "export failed: {err}");

    let (ok, _, err) = run_cli(
        &[
            "--vault",
            restored_vault_str,
            "--key-file",
            restored_key_str,
            "init",
            "--min-kdf",
            "--no-recovery",
        ],
        &format!("{PW_2}\n{PW_2}\n"),
    );
    assert!(ok, "init restored vault failed: {err}");

    let (ok, out, err) = run_cli(
        &[
            "--vault",
            restored_vault_str,
            "--key-file",
            restored_key_str,
            "import",
            "-i",
            exp_str,
            "--format",
            "encrypted",
            "--import-key-file",
            exp_k_str,
        ],
        &format!("{PW_2}\n{EXPORT_PW}\n"),
    );
    assert!(ok, "import encrypted failed: {err}");
    assert!(out.contains("Imported 2 entry/entries"));

    let (ok, out, err) = run_cli(
        &[
            "--vault",
            restored_vault_str,
            "--key-file",
            restored_key_str,
            "get",
            "GitHub",
            "--reveal",
            "--history",
        ],
        &format!("{PW_2}\n"),
    );
    assert!(ok, "get restored failed: {err}");
    assert!(out.contains("Updated!GitHub#Pass2026"));
    assert!(out.contains("Initial!GitHub#Pass2026"));
    assert!(out.contains("alice@example.com"));
    assert!(out.contains("https://github.com"));
}
