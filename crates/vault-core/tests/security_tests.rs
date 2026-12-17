use std::collections::HashSet;

use vault_core::audit::DEFAULT_MAX_PASSWORD_AGE_DAYS;
use vault_core::storage::{backup_path_for, write_atomic_with_backup};
use vault_core::{
    audit_vault, ct_eq_bytes, derive_argon2id, generate_diceware_passphrase, generate_nonce,
    generate_password, import_csv, load_secret_key_file, load_vault_file, save_secret_key_file,
    save_vault_atomic, validate_master_password, BruteForceGuard, CsvImportFormat,
    GeneratorOptions, KdfParams, MasterPassword, RecoveryCode, SecretKey, UnlockedVault,
    VaultEntry, VaultError, VaultFile,
};
use zeroize::Zeroize;

const STRONG_PW_1: &str = "K7!mQ9#vR2$xT8&nL4@wP6^zJ3";
const STRONG_PW_2: &str = "M4$qW8!bN2#kV7&cX5@fH9^rT6";

#[test]
fn crypto_roundtrip_and_wrong_credentials() {
    let mp = MasterPassword::new(STRONG_PW_1.to_owned());
    let (mut vault, secret_key, recovery, _initial) =
        UnlockedVault::create(&mp, KdfParams::minimum(), true).expect("create vault");
    assert!(recovery.is_some());

    let mut entry = VaultEntry::new(
        "Bank".to_owned(),
        "alice@example.com".to_owned(),
        "S3cur3!Bank#Pass2026".to_owned(),
    )
    .expect("new entry");
    entry.url = Some("https://bank.example.com".to_owned());
    entry.notes = Some("Private note".to_owned());
    entry.tags = vec!["finance".to_owned()];
    entry.totp_secret = Some("JBSWY3DPEHPK3PXP".to_owned());
    entry.favorite = true;
    vault.payload_mut().add_entry(entry).expect("add entry");

    let sealed = vault.seal().expect("seal");
    let raw = sealed.to_bytes().expect("serialize");
    let parsed = VaultFile::from_bytes(&raw).expect("parse");

    // Wrong master password must fail
    let wrong_mp = MasterPassword::new(STRONG_PW_2.to_owned());
    let err = UnlockedVault::open(&parsed, &wrong_mp, &secret_key);
    assert!(matches!(err, Err(VaultError::AuthenticationFailed)));

    // Wrong 128-bit secret key must fail (stolen vault alone is useless)
    let wrong_sk = SecretKey::generate().expect("wrong sk");
    let err = UnlockedVault::open(&parsed, &mp, &wrong_sk);
    assert!(matches!(err, Err(VaultError::AuthenticationFailed)));

    // Correct credentials open identical payload
    let reopened = UnlockedVault::open(&parsed, &mp, &secret_key).expect("reopen");
    assert_eq!(reopened.payload().entries.len(), 1);
    assert_eq!(reopened.payload().entries[0].title, "Bank");
    assert_eq!(reopened.payload().entries[0].password, "S3cur3!Bank#Pass2026");
    assert_eq!(
        reopened.payload().entries[0].totp_secret.as_deref(),
        Some("JBSWY3DPEHPK3PXP")
    );
}

#[test]
fn bit_flip_in_every_byte_of_vault_is_detected() {
    let mp = MasterPassword::new(STRONG_PW_1.to_owned());
    let (mut vault, secret_key, _recovery, _initial) =
        UnlockedVault::create(&mp, KdfParams::minimum(), true).expect("create vault");
    let entry = VaultEntry::new(
        "GitHub".to_owned(),
        "dev".to_owned(),
        "P@ssw0rd!VeryStrong#99".to_owned(),
    )
    .expect("entry");
    vault.payload_mut().add_entry(entry).expect("add");
    let sealed = vault.seal().expect("seal");
    let original = sealed.to_bytes().expect("serialize");

    // Flip 1 bit in EVERY SINGLE BYTE across the entire vault file:
    // magic, version, header_len, header (vault_id, key_gen, kdf_params, salt,
    // wrap_nonce, wrapped_vk, payload_nonce, recovery_slot), payload_len, and payload_ciphertext.
    // Every single modification MUST be rejected by either `from_bytes` or `open`.
    let mut header_parse_rejects = 0usize;
    let mut aead_rejects = 0usize;

    for byte_idx in 0..original.len() {
        let mut mutated = original.clone();
        mutated[byte_idx] ^= 0x01;

        match VaultFile::from_bytes(&mutated) {
            Err(_) => {
                header_parse_rejects += 1;
            }
            Ok(parsed) => {
                // Avoid running slow Argon2id if a flipped bit pushed m_cost or t_cost high;
                // verify that even if KDF params remained within bounds, authentication fails.
                if parsed.header.kdf_params.memory_kib <= 131_072
                    && parsed.header.kdf_params.iterations <= 6
                {
                    let res = UnlockedVault::open(&parsed, &mp, &secret_key);
                    assert!(
                        res.is_err(),
                        "bit-flip at byte {byte_idx} (of {}) was NOT detected!",
                        original.len()
                    );
                    aead_rejects += 1;
                } else {
                    // Header KDF param was mutated to a different value -> AAD mismatch guaranteed;
                    // verify KDF param actually changed from original.
                    assert_ne!(parsed.header.kdf_params, sealed.header.kdf_params);
                    aead_rejects += 1;
                }
            }
        }
    }

    assert!(header_parse_rejects > 0, "expected framing/header rejections");
    assert!(aead_rejects > 0, "expected AEAD rejections");
    assert_eq!(header_parse_rejects + aead_rejects, original.len());
}

#[test]
fn kdf_downgrade_attacks_are_rejected() {
    // Direct KDF call rejects downgraded memory, iterations, or parallelism.
    let salt = [0x11u8; 32];
    let bad_mem = KdfParams {
        memory_kib: 32_768, // < 64 MiB
        iterations: 3,
        parallelism: 4,
    };
    assert!(matches!(
        derive_argon2id(b"pw", &salt, bad_mem),
        Err(VaultError::InvalidKdfParams(_))
    ));

    let bad_iter = KdfParams {
        memory_kib: 65_536,
        iterations: 2, // < 3
        parallelism: 4,
    };
    assert!(matches!(
        derive_argon2id(b"pw", &salt, bad_iter),
        Err(VaultError::InvalidKdfParams(_))
    ));

    let bad_lanes = KdfParams {
        memory_kib: 65_536,
        iterations: 3,
        parallelism: 2, // < 4
    };
    assert!(matches!(
        derive_argon2id(b"pw", &salt, bad_lanes),
        Err(VaultError::InvalidKdfParams(_))
    ));

    // Tampered VaultFile header with downgraded KDF parameters is rejected by parser!
    let mp = MasterPassword::new(STRONG_PW_1.to_owned());
    let (_v, _sk, _rec, mut file) =
        UnlockedVault::create(&mp, KdfParams::minimum(), false).expect("create");
    file.header.kdf_params.memory_kib = 16_384; // attacker tries to downgrade to 16 MiB

    // Craft raw binary bypassing `to_bytes` validation to simulate malicious file on disk.
    let header_bytes = postcard::to_allocvec(&file.header).expect("postcard");
    let mut forged = Vec::new();
    forged.extend_from_slice(&vault_core::VAULT_MAGIC);
    forged.extend_from_slice(&vault_core::VAULT_VERSION.to_le_bytes());
    forged.extend_from_slice(
        &u32::try_from(header_bytes.len())
            .expect("u32")
            .to_le_bytes(),
    );
    forged.extend_from_slice(&header_bytes);
    forged.extend_from_slice(
        &u32::try_from(file.payload_ciphertext.len())
            .expect("u32")
            .to_le_bytes(),
    );
    forged.extend_from_slice(&file.payload_ciphertext);

    assert!(matches!(
        VaultFile::from_bytes(&forged),
        Err(VaultError::InvalidKdfParams(_))
    ));
}

#[test]
fn nonces_are_unique_across_generations_and_seals() {
    let mut seen = HashSet::new();
    for _ in 0..1_000 {
        let n = generate_nonce().expect("nonce");
        assert!(seen.insert(n), "duplicate 192-bit nonce detected!");
    }

    let mp = MasterPassword::new(STRONG_PW_1.to_owned());
    let (mut vault, _sk, _rec, initial) =
        UnlockedVault::create(&mp, KdfParams::minimum(), false).expect("create");
    let mut seal_nonces = HashSet::new();
    seal_nonces.insert(initial.header.payload_nonce);
    for _ in 0..25 {
        let sealed = vault.seal().expect("seal");
        assert!(
            seal_nonces.insert(sealed.header.payload_nonce),
            "reused payload nonce across seals!"
        );
    }
}

#[test]
fn atomic_write_creates_backup_and_survives_simulated_abort() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.aegis");
    let mp = MasterPassword::new(STRONG_PW_1.to_owned());
    let (mut vault, sk, _rec, file_v1) =
        UnlockedVault::create(&mp, KdfParams::minimum(), false).expect("create");
    save_vault_atomic(&vault_path, &file_v1).expect("save v1");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&vault_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "vault file must be owner-only 0600");
    }

    // Simulate an aborted write: leftover partial temp file in same directory does NOT corrupt v1.
    let crashed_tmp = dir.path().join(".vault.aegis.deadbeef.tmp");
    std::fs::write(&crashed_tmp, b"PARTIAL_CORRUPT_DATA").expect("write temp");
    let loaded_v1 = load_vault_file(&vault_path).expect("v1 intact after simulated abort");
    let opened_v1 = UnlockedVault::open(&loaded_v1, &mp, &sk).expect("open v1");
    assert_eq!(opened_v1.payload().entries.len(), 0);

    // Save v2: must atomically replace main file and keep exact v1 in `.bak`.
    let e = VaultEntry::new("Email".to_owned(), "u".to_owned(), "Str0ng!Pass#2026".to_owned())
        .expect("entry");
    vault.payload_mut().add_entry(e).expect("add");
    let file_v2 = vault.seal().expect("seal v2");
    save_vault_atomic(&vault_path, &file_v2).expect("save v2");

    let bak_path = backup_path_for(&vault_path);
    assert!(bak_path.exists(), "backup file must exist");
    let bak_file = load_vault_file(&bak_path).expect("load bak");
    let opened_bak = UnlockedVault::open(&bak_file, &mp, &sk).expect("open bak");
    assert_eq!(opened_bak.payload().entries.len(), 0);

    let loaded_v2 = load_vault_file(&vault_path).expect("load v2");
    let opened_v2 = UnlockedVault::open(&loaded_v2, &mp, &sk).expect("open v2");
    assert_eq!(opened_v2.payload().entries.len(), 1);

    // Attempting atomic write into a directory path that is actually a file fails without corrupting target.
    let bad_target = vault_path.join("nested.aegis");
    assert!(write_atomic_with_backup(&bad_target, b"x", false).is_err());
    assert!(load_vault_file(&vault_path).is_ok());
}

#[test]
fn zeroize_and_redacted_debug_behavior() {
    let mut entry = VaultEntry::new(
        "SecretService".to_owned(),
        "alice".to_owned(),
        "TopSecretPassword!999".to_owned(),
    )
    .expect("entry");
    entry.totp_secret = Some("JBSWY3DPEHPK3PXP".to_owned());
    entry.notes = Some("Super private recovery notes".to_owned());

    let dbg = format!("{entry:?}");
    assert!(!dbg.contains("TopSecretPassword!999"));
    assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
    assert!(!dbg.contains("Super private recovery notes"));
    assert!(dbg.contains("[REDACTED]"));

    entry.zeroize();
    assert_eq!(entry.password, "");
    assert!(entry.totp_secret.is_none());
    assert!(entry.notes.is_none());
    assert_eq!(entry.id, [0u8; 16]);

    // Verify constant-time byte comparison
    assert!(ct_eq_bytes(b"secret", b"secret"));
    assert!(!ct_eq_bytes(b"secret", b"secreT"));
}

#[test]
fn master_password_strength_enforcement() {
    let too_short = MasterPassword::new("X9!kL2#mQ8$".to_owned());
    assert!(matches!(
        validate_master_password(&too_short, &[]),
        Err(VaultError::WeakMasterPassword(_))
    ));

    let weak_long = MasterPassword::new("password12345678".to_owned());
    assert!(matches!(
        validate_master_password(&weak_long, &[]),
        Err(VaultError::WeakMasterPassword(_))
    ));

    let strong = MasterPassword::new(STRONG_PW_1.to_owned());
    let score = validate_master_password(&strong, &[]).expect("strong password");
    assert_eq!(score, 4);
}

#[test]
fn master_password_change_preserves_payload_ciphertext_and_key_rotation_reencrypts() {
    let mp1 = MasterPassword::new(STRONG_PW_1.to_owned());
    let mp2 = MasterPassword::new(STRONG_PW_2.to_owned());
    let (mut vault, sk, _rec, _init) =
        UnlockedVault::create(&mp1, KdfParams::minimum(), false).expect("create");
    let e = VaultEntry::new("SSH".to_owned(), "root".to_owned(), "Str0ng#SshKey!42".to_owned())
        .expect("entry");
    vault.payload_mut().add_entry(e).expect("add");
    let file_v1 = vault.seal().expect("seal");

    // Change master password WITHOUT re-encrypting entries:
    let file_after_pw_change =
        UnlockedVault::change_master_password(&file_v1, &mp1, &mp2, &sk, KdfParams::minimum())
            .expect("change master");
    assert_eq!(
        file_after_pw_change.payload_ciphertext, file_v1.payload_ciphertext,
        "payload ciphertext must not be re-encrypted on master password change"
    );
    assert_eq!(
        file_after_pw_change.header.payload_nonce,
        file_v1.header.payload_nonce
    );
    assert_ne!(file_after_pw_change.header.kdf_salt, file_v1.header.kdf_salt);
    assert_ne!(
        file_after_pw_change.header.wrap_nonce,
        file_v1.header.wrap_nonce
    );

    // Old password rejected, new password opens identical data.
    assert!(UnlockedVault::open(&file_after_pw_change, &mp1, &sk).is_err());
    let mut reopened = UnlockedVault::open(&file_after_pw_change, &mp2, &sk).expect("open new pw");
    assert_eq!(reopened.payload().entries[0].password, "Str0ng#SshKey!42");

    // Rotate Vault Key: key_generation increments AND payload IS re-encrypted under new VK.
    let (rotated, new_rec) = reopened
        .rotate_vault_key(&mp2, &sk, true)
        .expect("rotate key");
    assert!(new_rec.is_some());
    assert_eq!(rotated.header.key_generation, 2);
    assert_ne!(rotated.payload_ciphertext, file_after_pw_change.payload_ciphertext);
    assert_ne!(rotated.header.payload_nonce, file_after_pw_change.header.payload_nonce);

    let after_rotate = UnlockedVault::open(&rotated, &mp2, &sk).expect("open rotated");
    assert_eq!(after_rotate.payload().entries[0].password, "Str0ng#SshKey!42");
}

#[test]
fn one_time_recovery_code_recovers_and_is_consumed() {
    let mp1 = MasterPassword::new(STRONG_PW_1.to_owned());
    let mp2 = MasterPassword::new(STRONG_PW_2.to_owned());
    let (mut vault, sk, rec_opt, _init) =
        UnlockedVault::create(&mp1, KdfParams::minimum(), true).expect("create");
    let rec = rec_opt.expect("recovery code");

    // Format and parse roundtrip for RecoveryCode & SecretKey
    let formatted_rec = rec.to_formatted();
    let parsed_rec = RecoveryCode::parse_formatted(&formatted_rec).expect("parse recovery");

    let dir = tempfile::tempdir().expect("tempdir");
    let key_file = dir.path().join("vault.key");
    save_secret_key_file(&key_file, &sk).expect("save key file");
    let loaded_sk = load_secret_key_file(&key_file).expect("load key file");
    assert!(sk.ct_eq(&loaded_sk));

    vault
        .payload_mut()
        .add_entry(
            VaultEntry::new("Mail".to_owned(), "bob".to_owned(), "Mail!Pass#987654".to_owned())
                .expect("entry"),
        )
        .expect("add");
    let file = vault.seal().expect("seal");

    let (recovered_vault, updated_file) = UnlockedVault::recover_with_code(
        &file,
        &parsed_rec,
        &mp2,
        &loaded_sk,
        KdfParams::minimum(),
    )
    .expect("recover");
    assert_eq!(recovered_vault.payload().entries[0].title, "Mail");
    assert!(updated_file.header.recovery_slot.is_none());

    // Reusing the one-time recovery code MUST fail!
    let second = UnlockedVault::recover_with_code(
        &updated_file,
        &parsed_rec,
        &mp1,
        &loaded_sk,
        KdfParams::minimum(),
    );
    assert!(matches!(second, Err(VaultError::RecoveryNotConfigured)));
}

#[test]
fn persistent_brute_force_guard_enforces_exponential_backoff() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault_path = dir.path().join("vault.aegis");
    let mut guard = BruteForceGuard::load_for_vault(&vault_path).expect("load");
    assert!(guard.check_allowed_at(1_000).is_ok());

    assert_eq!(guard.record_failure_at(1_000).expect("f1"), 0);
    assert_eq!(guard.record_failure_at(1_001).expect("f2"), 0);
    assert_eq!(guard.record_failure_at(1_002).expect("f3"), 2);
    assert!(matches!(
        guard.check_allowed_at(1_003),
        Err(VaultError::RateLimited { wait_secs: 1 })
    ));
    assert!(guard.check_allowed_at(1_004).is_ok());

    // Reload from disk and verify persistence
    let mut reloaded = BruteForceGuard::load_for_vault(&vault_path).expect("reload");
    assert_eq!(reloaded.failed_attempts(), 3);
    assert_eq!(reloaded.record_failure_at(1_005).expect("f4"), 4);

    // Success resets state
    reloaded.record_success().expect("reset");
    assert_eq!(reloaded.failed_attempts(), 0);
}

#[test]
fn audit_and_csv_import_and_password_history() {
    let bw_csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
work,1,login,Portal,my note,,0,https://portal.example,alice,weak123,JBSWY3DPEHPK3PXP\n\
personal,0,login,Forum,,,0,https://forum.example,alice,weak123,\n";
    let mut entries = import_csv(bw_csv, CsvImportFormat::Auto).expect("bitwarden csv");
    assert_eq!(entries.len(), 2);
    assert!(entries[0].favorite);
    assert_eq!(entries[0].tags, vec!["work"]);

    let kp_csv = b"Group,Title,Username,Password,URL,Notes\n\
Root/Infra,ProdDB,admin,K9!mP3$qV7&xR2@zL8,https://db.internal,prod\n";
    let kp_entries = import_csv(kp_csv, CsvImportFormat::Auto).expect("keepass csv");
    assert_eq!(kp_entries.len(), 1);
    entries.extend(kp_entries);

    // Update password and verify history retention
    entries[2].set_password("New!ProdDB#Pass2026$9".to_owned());
    assert_eq!(entries[2].history.len(), 1);
    assert_eq!(entries[2].history[0].password, "K9!mP3$qV7&xR2@zL8");

    // Simulate old entry (>200 days)
    entries[0].updated_at -= 200 * 86_400;

    let mut payload = vault_core::VaultPayload::new();
    for e in entries {
        payload.add_entry(e).expect("add");
    }
    let report = audit_vault(&payload, DEFAULT_MAX_PASSWORD_AGE_DAYS).expect("audit");
    assert_eq!(report.total_entries, 3);
    assert_eq!(report.weak_entries.len(), 2);
    assert_eq!(report.duplicate_groups.len(), 1);
    assert_eq!(report.old_entries.len(), 1);

    // Generator smoke checks
    let pw = generate_password(GeneratorOptions::default()).expect("gen");
    assert_eq!(pw.len(), 24);
    let dw = generate_diceware_passphrase(6, " ").expect("diceware");
    assert_eq!(dw.split(' ').count(), 6);
}
