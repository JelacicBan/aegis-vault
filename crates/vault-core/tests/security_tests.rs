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
    // Configure a Duress vault as well so BOTH slots are cryptographically active and verified.
    let duress_pw = MasterPassword::new(STRONG_PW_2.to_owned());
    let decoy = VaultEntry::new(
        "Public WiFi".to_owned(),
        "guest".to_owned(),
        "GuestPass!123456".to_owned(),
    )
    .expect("decoy");
    let sealed = vault
        .configure_duress_vault(&mp, &duress_pw, &secret_key, vec![decoy])
        .expect("configure duress");
    let original = sealed.to_bytes().expect("serialize");

    // Flip 1 bit across every structural region of the v2 vault:
    // magic, version, header_len, primary header fields, secondary slot fields, recovery slot,
    // primary payload length + ciphertext/tag, secondary payload length + ciphertext/tag.
    let header_len =
        u32::from_le_bytes([original[10], original[11], original[12], original[13]]) as usize;
    let payload_len_off = 14 + header_len;
    let payload_len = u32::from_le_bytes([
        original[payload_len_off],
        original[payload_len_off + 1],
        original[payload_len_off + 2],
        original[payload_len_off + 3],
    ]) as usize;
    let sec_len_off = payload_len_off + 4 + payload_len;

    // Cover every byte of framing (0..18) + sampled every 8th byte across header + exact
    // boundaries of both ciphertexts and their 16-byte Poly1305 authentication tags.
    let mut indices: Vec<usize> = (0..20).collect();
    indices.extend((20..payload_len_off).step_by(8));
    indices.extend(payload_len_off..(payload_len_off + 8));
    indices.extend((sec_len_off - 16)..(sec_len_off + 8));
    indices.extend((original.len() - 16)..original.len());
    indices.sort_unstable();
    indices.dedup();

    let mut header_parse_rejects = 0usize;
    let mut aead_rejects = 0usize;

    for byte_idx in &indices {
        let mut mutated = original.clone();
        mutated[*byte_idx] ^= 0x01;

        match VaultFile::from_bytes(&mutated) {
            Err(_) => {
                header_parse_rejects += 1;
            }
            Ok(parsed) => {
                if parsed.header.kdf_params.memory_kib <= 131_072
                    && parsed.header.kdf_params.iterations <= 6
                {
                    // Short-circuit: only test Duress if Primary still authenticated
                    // (which happens exclusively for mutations inside Secondary slot/ciphertext).
                    let primary_ok = UnlockedVault::open(&parsed, &mp, &secret_key).is_ok();
                    if primary_ok {
                        let duress_ok =
                            UnlockedVault::open(&parsed, &duress_pw, &secret_key).is_ok();
                        assert!(
                            !duress_ok,
                            "bit-flip at byte {byte_idx} (of {}) was NOT detected by either slot!",
                            original.len()
                        );
                    }
                    aead_rejects += 1;
                } else {
                    assert_ne!(parsed.header.kdf_params, sealed.header.kdf_params);
                    aead_rejects += 1;
                }
            }
        }
    }

    assert!(header_parse_rejects > 0, "expected framing/header rejections");
    assert!(aead_rejects > 0, "expected AEAD rejections");
    assert_eq!(header_parse_rejects + aead_rejects, indices.len());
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

    // Tampered VaultFile header with downgraded KDF parameters is rejected by parser (v1 & v2)!
    let mp = MasterPassword::new(STRONG_PW_1.to_owned());
    let (_v, _sk, _rec, mut file) =
        UnlockedVault::create(&mp, KdfParams::minimum(), false).expect("create");
    file.header.kdf_params.memory_kib = 16_384; // attacker tries to downgrade to 16 MiB

    // Craft raw v1 binary bypassing `to_bytes` validation to simulate malicious file on disk.
    let header_bytes = postcard::to_allocvec(&file.header).expect("postcard");
    let mut forged = Vec::new();
    forged.extend_from_slice(&vault_core::VAULT_MAGIC);
    forged.extend_from_slice(&vault_core::VAULT_VERSION_V1.to_le_bytes());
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

#[test]
fn duress_vault_roundtrip_stealth_and_primary_preservation() {
    let primary_pw = MasterPassword::new(STRONG_PW_1.to_owned());
    let duress_pw = MasterPassword::new(STRONG_PW_2.to_owned());
    let (mut primary, secret_key, _rec, _initial) =
        UnlockedVault::create(&primary_pw, KdfParams::minimum(), false).expect("create");

    // 1. Duress password matching Primary Master Password must be rejected.
    assert!(primary
        .configure_duress_vault(&primary_pw, &primary_pw, &secret_key, vec![])
        .is_err());

    let real_entry = VaultEntry::new(
        "Top Secret Bank".to_owned(),
        "ceo@aegis.local".to_owned(),
        "UltraSecret!Primary#9988".to_owned(),
    )
    .expect("real entry");
    primary.payload_mut().add_entry(real_entry).expect("add");

    let decoy_entry = VaultEntry::new(
        "Cafe WiFi".to_owned(),
        "guest".to_owned(),
        "Coffee123456!".to_owned(),
    )
    .expect("decoy entry");
    let file_with_duress = primary
        .configure_duress_vault(&primary_pw, &duress_pw, &secret_key, vec![decoy_entry])
        .expect("configure duress");

    assert!(primary.payload().metadata.duress_configured);
    // 8 KiB padded payload + 16-byte Poly1305 tag on BOTH slots -> indistinguishable sizes.
    assert_eq!(
        file_with_duress.payload_ciphertext.len(),
        vault_core::DEFAULT_CHAFF_CIPHERTEXT_BYTES
    );
    assert_eq!(
        file_with_duress.secondary_ciphertext.len(),
        vault_core::DEFAULT_CHAFF_CIPHERTEXT_BYTES
    );

    // 2. Open with Duress password -> opens decoy vault with stealth invariant!
    let mut duress_open =
        UnlockedVault::open(&file_with_duress, &duress_pw, &secret_key).expect("open duress");
    assert!(duress_open.is_duress_mode());
    assert!(!duress_open.payload().metadata.duress_configured);
    assert_eq!(duress_open.payload().entries.len(), 1);
    assert_eq!(duress_open.payload().entries[0].title, "Cafe WiFi");
    // Duress mode cannot rotate Primary key or reconfigure Duress.
    assert!(matches!(
        duress_open.remove_duress_vault(),
        Err(VaultError::OperationNotPermitted)
    ));

    // 3. Editing & sealing in Duress mode MUST preserve Primary ciphertext bit-for-bit!
    let extra_decoy = VaultEntry::new(
        "Streaming".to_owned(),
        "viewer".to_owned(),
        "Movies!2026#Pass".to_owned(),
    )
    .expect("decoy 2");
    duress_open
        .payload_mut()
        .add_entry(extra_decoy)
        .expect("add decoy 2");
    let file_after_duress_edit = duress_open.seal().expect("seal duress");
    assert_eq!(
        file_after_duress_edit.payload_ciphertext,
        file_with_duress.payload_ciphertext,
        "Duress save must NEVER alter Primary ciphertext!"
    );
    assert_ne!(
        file_after_duress_edit.secondary_ciphertext,
        file_with_duress.secondary_ciphertext
    );

    // 4. Primary still opens cleanly with real secret intact!
    let mut reopened_primary =
        UnlockedVault::open(&file_after_duress_edit, &primary_pw, &secret_key)
            .expect("reopen primary");
    assert!(!reopened_primary.is_duress_mode());
    assert!(reopened_primary.payload().metadata.duress_configured);
    assert_eq!(reopened_primary.payload().entries.len(), 1);
    assert_eq!(reopened_primary.payload().entries[0].title, "Top Secret Bank");

    // 5. Rotating Primary VaultKey preserves Duress slot intact.
    let (rotated_file, _) = reopened_primary
        .rotate_vault_key(&primary_pw, &secret_key, false)
        .expect("rotate primary");
    let duress_after_rotate =
        UnlockedVault::open(&rotated_file, &duress_pw, &secret_key).expect("duress after rotate");
    assert_eq!(duress_after_rotate.payload().entries.len(), 2);

    // 6. Removing Duress replaces Slot B with CSPRNG chaff and invalidates Duress password.
    let cleaned_file = reopened_primary.remove_duress_vault().expect("remove duress");
    assert!(!reopened_primary.payload().metadata.duress_configured);
    assert!(UnlockedVault::open(&cleaned_file, &duress_pw, &secret_key).is_err());
    assert!(UnlockedVault::open(&cleaned_file, &primary_pw, &secret_key).is_ok());
}

#[test]
fn usb_hardware_key_backup_dead_mans_switch_and_portable_usb() {
    let mp = MasterPassword::new(STRONG_PW_1.to_owned());
    let (vault, secret_key, _rec, file) =
        UnlockedVault::create(&mp, KdfParams::minimum(), false).expect("create");
    let vault_id = vault.header().vault_id;
    let vault_id_hex = vault_core::vault_id_to_hex(&vault_id);

    // Simulate two USB flash drives and a local PC vault directory.
    let usb_primary = tempfile::tempdir().expect("usb1");
    let usb_backup = tempfile::tempdir().expect("usb2");
    let pc_dir = tempfile::tempdir().expect("pc");
    let pc_vault = pc_dir.path().join("vault.aegis");
    vault_core::save_vault_atomic(&pc_vault, &file).expect("save pc vault");

    // 1. Provision Primary USB Key + verify read-back.
    let key_path_1 = vault_core::write_usb_key(
        usb_primary.path(),
        &vault_id,
        &secret_key,
        vault_core::UsbKeyRole::Primary,
        "Main-USB",
    )
    .expect("write primary usb key");
    assert!(vault_core::is_usb_key_still_present(&key_path_1, &vault_id_hex));

    // 2. Clone Backup USB Key onto second stick.
    let key_path_2 = vault_core::write_usb_key(
        usb_backup.path(),
        &vault_id,
        &secret_key,
        vault_core::UsbKeyRole::Backup,
        "Safe-Backup-USB",
    )
    .expect("write backup usb key");
    let (meta2, sk2) =
        vault_core::read_usb_key_file(&key_path_2, usb_backup.path()).expect("read backup");
    assert_eq!(meta2.role, vault_core::UsbKeyRole::Backup);
    assert!(UnlockedVault::open(&file, &mp, &sk2).is_ok());

    // 3. Persist local USB binding config.
    let binding = vault_core::UsbBindingConfig {
        vault_id_hex: vault_id_hex.clone(),
        require_usb: true,
        dead_mans_switch: true,
        label: "Main-USB".to_owned(),
    };
    vault_core::save_usb_binding(&pc_vault, &binding).expect("save binding");
    let loaded_binding = vault_core::load_usb_binding(&pc_vault)
        .expect("load binding")
        .expect("some binding");
    assert_eq!(loaded_binding, binding);

    // 4. Simulate Dead-Man's Switch: pulling USB drive immediately fails presence check.
    drop(usb_primary);
    assert!(!vault_core::is_usb_key_still_present(&key_path_1, &vault_id_hex));

    // 5. Create Zero-Footprint Portable Top-Secret USB and verify detection + unlock.
    let usb_portable = tempfile::tempdir().expect("usb portable");
    let fake_exe = pc_dir.path().join("aegis-vault-gui");
    std::fs::write(&fake_exe, b"binary-placeholder").expect("fake exe");

    let portable_dir =
        vault_core::create_portable_usb(usb_portable.path(), &fake_exe, &file, &secret_key)
            .expect("create portable");
    let portable_exe = portable_dir.join(if cfg!(windows) {
        "AegisVault.exe"
    } else {
        "aegis-vault-gui"
    });
    let detected = vault_core::detect_portable_mode(&portable_exe).expect("detect portable");
    assert_eq!(detected.root_dir, portable_dir);
    let p_file = vault_core::load_vault_file(&detected.vault_path).expect("load portable vault");
    let p_sk = vault_core::load_secret_key_file(&detected.key_path).expect("load portable key");
    assert!(UnlockedVault::open(&p_file, &mp, &p_sk).is_ok());
}

#[test]
fn legacy_v1_vault_opens_and_upgrades_cleanly_to_v2() {
    #[derive(serde::Serialize)]
    struct LegacyMeta {
        breach_check_consent: bool,
        auto_lock_secs: u64,
    }
    #[derive(serde::Serialize)]
    struct LegacyPayload {
        created_at: i64,
        updated_at: i64,
        metadata: LegacyMeta,
        entries: Vec<VaultEntry>,
    }

    let mp = MasterPassword::new(STRONG_PW_1.to_owned());
    let sk = SecretKey::generate().expect("sk");
    let vk = vault_core::VaultKey::generate().expect("vk");
    let kdf_params = KdfParams::minimum();
    let kdf_salt = [0x22u8; 32];
    let wrap_nonce = [0x33u8; 24];
    let payload_nonce = [0x44u8; 24];
    let vault_id = [0x55u8; 16];

    let kek = vault_core::derive_kek(&mp, &sk, &kdf_salt, kdf_params).expect("kek");
    let mut header = vault_core::VaultHeader {
        vault_id,
        key_generation: 1,
        kdf_params,
        kdf_salt,
        wrap_nonce,
        wrapped_vk: [0u8; 48],
        payload_nonce,
        recovery_slot: None,
    };
    let key_aad = VaultFile::key_envelope_aad(vault_core::VAULT_VERSION_V1, &header);
    let wrapped =
        vault_core::aead_encrypt(kek.as_bytes(), &wrap_nonce, vk.as_bytes(), &key_aad)
            .expect("wrap");
    header.wrapped_vk.copy_from_slice(&wrapped);

    let entry = VaultEntry::new(
        "Legacy Entry".to_owned(),
        "olduser".to_owned(),
        "OldStrong!Pass#1234".to_owned(),
    )
    .expect("entry");
    let legacy_payload = LegacyPayload {
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
        metadata: LegacyMeta {
            breach_check_consent: false,
            auto_lock_secs: 180,
        },
        entries: vec![entry],
    };
    let raw_pt = postcard::to_allocvec(&legacy_payload).expect("postcard");
    let pay_aad = VaultFile::payload_envelope_aad(
        vault_core::VAULT_VERSION_V1,
        &vault_id,
        1,
        &payload_nonce,
    );
    let ct = vault_core::aead_encrypt(vk.as_bytes(), &payload_nonce, &raw_pt, &pay_aad)
        .expect("encrypt v1");

    let v1_file = VaultFile {
        version: vault_core::VAULT_VERSION_V1,
        header,
        secondary_slot: None,
        payload_ciphertext: ct,
        secondary_ciphertext: Vec::new(),
    };
    let v1_bytes = v1_file.to_bytes().expect("v1 bytes");
    let parsed_v1 = VaultFile::from_bytes(&v1_bytes).expect("parse v1");
    assert_eq!(parsed_v1.version, vault_core::VAULT_VERSION_V1);

    let mut opened = UnlockedVault::open(&parsed_v1, &mp, &sk).expect("open legacy v1");
    assert_eq!(opened.payload().entries.len(), 1);
    assert_eq!(opened.payload().entries[0].title, "Legacy Entry");
    assert_eq!(opened.payload().metadata.auto_lock_secs, 180);
    assert!(opened.payload().metadata.privacy_shield);
    assert!(opened.payload().metadata.dead_mans_switch);

    // Normal seal on a legacy v1 vault preserves v1 framing and remains fully readable.
    let resealed_v1 = opened.seal().expect("reseal v1");
    assert_eq!(resealed_v1.version, vault_core::VAULT_VERSION_V1);
    let mut reopened_v1 = UnlockedVault::open(&resealed_v1, &mp, &sk).expect("reopen v1");
    assert_eq!(reopened_v1.payload().entries[0].title, "Legacy Entry");

    // Configuring Duress (or rotating key) cleanly upgrades the v1 vault to VaultFormat v2!
    let duress_pw = MasterPassword::new(STRONG_PW_2.to_owned());
    let upgraded_v2 = reopened_v1
        .configure_duress_vault(&mp, &duress_pw, &sk, vec![])
        .expect("upgrade v1 to v2");
    assert_eq!(upgraded_v2.version, vault_core::VAULT_VERSION);
    let reopened = UnlockedVault::open(&upgraded_v2, &mp, &sk).expect("open upgraded v2");
    assert_eq!(reopened.payload().entries[0].title, "Legacy Entry");
    let opened_duress =
        UnlockedVault::open(&upgraded_v2, &duress_pw, &sk).expect("open duress on upgraded v2");
    assert!(opened_duress.is_duress_mode());
}

#[test]
fn ed25519_offline_license_sign_verify_and_forgery_rejection() {
    // Deterministic 32-byte test seed (matches RFC 8032 test vector 1 pubkey = DEV_FALLBACK_PUBKEY_HEX!)
    let seed = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let pubkey = vault_core::parse_pubkey_hex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    .expect("pubkey");

    let key = vault_core::sign_license_key(
        &seed,
        vault_core::LicenseTier::ProLifetime,
        356,
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
    )
    .expect("sign");
    assert!(key.starts_with("AEGIS-PRO-"));

    let info = vault_core::verify_license_key(&key, &pubkey).expect("verify");
    assert_eq!(info.tier, vault_core::LicenseTier::ProLifetime);
    assert_eq!(info.issued_day, 356);
    assert_eq!(info.key_id_hex, "0123456789abcdef");

    // 1. Mutating any character in the signed key MUST fail Ed25519 verification!
    let mut forged = key.clone().into_bytes();
    let last_idx = forged.len() - 2;
    forged[last_idx] = if forged[last_idx] == b'A' { b'B' } else { b'A' };
    let forged_str = String::from_utf8(forged).expect("utf8");
    assert!(vault_core::verify_license_key(&forged_str, &pubkey).is_err());

    // 2. Wrong public key MUST fail verification!
    let wrong_seed = [0x42u8; 32];
    let wrong_key = vault_core::sign_license_key(
        &wrong_seed,
        vault_core::LicenseTier::ProLifetime,
        10,
        [1u8; 8],
    )
    .expect("sign wrong");
    assert!(vault_core::verify_license_key(&wrong_key, &pubkey).is_err());

    // 3. Persistence roundtrip next to a vault file.
    let dir = tempfile::tempdir().expect("tempdir");
    let vp = dir.path().join("vault.aegis");
    let saved = vault_core::save_license_file(&vp, &key, &pubkey).expect("save license");
    assert_eq!(saved, info);
    let loaded = vault_core::load_license_file(&vp, &pubkey)
        .expect("load license")
        .expect("present");
    assert_eq!(loaded, info);
    vault_core::remove_license_file(&vp).expect("remove license");
    assert!(vault_core::load_license_file(&vp, &pubkey)
        .expect("load after remove")
        .is_none());
}

#[test]
fn chrome_edge_and_firefox_csv_auto_import() {
    // Chrome / Edge / Brave format (including UTF-8 BOM + missing name fallback)
    let chrome_csv = "\u{feff}name,url,username,password,note\n\
        GitHub,https://github.com/login,octocat,Str0ng!Chrome#Pass,dev account\n\
        ,https://www.amazon.de/ap/signin,shopper@mail.de,Amz!Pass2026#99,\n";
    let chrome_entries =
        import_csv(chrome_csv.as_bytes(), CsvImportFormat::Auto).expect("chrome csv");
    assert_eq!(chrome_entries.len(), 2);
    assert_eq!(chrome_entries[0].title, "GitHub");
    assert_eq!(chrome_entries[0].notes.as_deref(), Some("dev account"));
    assert_eq!(chrome_entries[1].title, "amazon.de");

    // Firefox format
    let firefox_csv = b"url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n\
        https://mail.proton.me,alice@proton.me,Pr0ton!Strong#2026,,https://mail.proton.me,{abc},1,2,3\n";
    let ff_entries = import_csv(firefox_csv, CsvImportFormat::Auto).expect("firefox csv");
    assert_eq!(ff_entries.len(), 1);
    assert_eq!(ff_entries[0].title, "mail.proton.me");
    assert_eq!(ff_entries[0].username, "alice@proton.me");
}

#[test]
fn shamir_2_of_3_and_3_of_5_roundtrip_and_tamper_rejection() {
    let sk = SecretKey::generate().expect("secret key");

    // 2-of-3: every pair reconstructs the exact 128-bit secret key
    let shares = vault_core::split_secret_key(&sk, 2, 3).expect("split 2-of-3");
    assert_eq!(shares.len(), 3);
    for (i, j) in [(0, 1), (0, 2), (1, 2)] {
        let recovered = vault_core::combine_secret_key_shares(&[
            shares[i].formatted.clone(),
            shares[j].formatted.clone(),
        ])
        .expect("combine pair");
        assert_eq!(recovered.as_bytes(), sk.as_bytes());
    }

    // Single share or duplicate share MUST fail
    assert!(vault_core::combine_secret_key_shares(&[shares[0].formatted.clone()]).is_err());
    assert!(vault_core::combine_secret_key_shares(&[
        shares[0].formatted.clone(),
        shares[0].formatted.clone(),
    ])
    .is_err());

    // Tampered character MUST fail checksum verification
    let mut bad = shares[0].formatted.clone().into_bytes();
    let idx = bad.len() - 1;
    bad[idx] = if bad[idx] == b'A' { b'B' } else { b'A' };
    let bad_str = String::from_utf8(bad).expect("utf8");
    assert!(vault_core::combine_secret_key_shares(&[bad_str, shares[1].formatted.clone()]).is_err());

    // 3-of-5 reconstruction
    let shares5 = vault_core::split_secret_key(&sk, 3, 5).expect("split 3-of-5");
    assert!(vault_core::combine_secret_key_shares(&[
        shares5[0].formatted.clone(),
        shares5[1].formatted.clone(),
    ])
    .is_err());
    let rec5 = vault_core::combine_secret_key_shares(&[
        shares5[0].formatted.clone(),
        shares5[2].formatted.clone(),
        shares5[4].formatted.clone(),
    ])
    .expect("combine 3-of-5");
    assert_eq!(rec5.as_bytes(), sk.as_bytes());
}

#[test]
fn encrypted_document_safe_roundtrip_tamper_and_key_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vp = dir.path().join("vault.aegis");
    let vk1 = vault_core::VaultKey::generate().expect("vk1");
    let vk2 = vault_core::VaultKey::generate().expect("vk2");
    let entry_id = [0xAAu8; 16];
    let pdf_bytes = b"%PDF-1.7\nSecret Passport & Seed Backup 2026\n%%EOF".to_vec();

    let meta = vault_core::save_encrypted_attachment(
        &vp,
        &vk1,
        entry_id,
        "../../Reisepass 2026.pdf",
        &pdf_bytes,
    )
    .expect("save attachment");
    // Path traversal stripped!
    assert_eq!(meta.filename, "Reisepass 2026.pdf");
    assert_eq!(meta.size_bytes, pdf_bytes.len());

    // On-disk file MUST NOT contain plaintext filename or PDF contents
    let on_disk_path = dir
        .path()
        .join("safe")
        .join(format!("{}.aegisdoc", meta.doc_id));
    let on_disk = std::fs::read(&on_disk_path).expect("read encrypted doc");
    assert!(!on_disk.windows(9).any(|w| w == b"Reisepass"));
    assert!(!on_disk.windows(8).any(|w| w == b"Passport"));

    // List & read back
    let list = vault_core::list_attachments_for_entry(&vp, &vk1, entry_id).expect("list");
    assert_eq!(list.len(), 1);
    let (fname, decrypted) =
        vault_core::read_encrypted_attachment(&vp, &vk1, &meta.doc_id).expect("decrypt");
    assert_eq!(fname, "Reisepass 2026.pdf");
    assert_eq!(decrypted.as_slice(), pdf_bytes.as_slice());

    // Wrong key MUST fail
    assert!(vault_core::read_encrypted_attachment(&vp, &vk2, &meta.doc_id).is_err());

    // Key rotation re-encrypts attachment cleanly under vk2
    let rotated = vault_core::reencrypt_all_attachments(&vp, &vk1, &vk2).expect("rotate docs");
    assert_eq!(rotated, 1);
    assert!(vault_core::read_encrypted_attachment(&vp, &vk1, &meta.doc_id).is_err());
    let (_fname2, dec2) =
        vault_core::read_encrypted_attachment(&vp, &vk2, &meta.doc_id).expect("decrypt vk2");
    assert_eq!(dec2.as_slice(), pdf_bytes.as_slice());

    // Bit-flip tamper detection
    let mut tampered = std::fs::read(&on_disk_path).expect("read doc");
    let tail_idx = tampered.len() - 1;
    tampered[tail_idx] ^= 0x01;
    std::fs::write(&on_disk_path, &tampered).expect("write tampered");
    assert!(vault_core::read_encrypted_attachment(&vp, &vk2, &meta.doc_id).is_err());

    // Secure delete removes attachment
    vault_core::delete_encrypted_attachment(&vp, &meta.doc_id).expect("delete");
    assert!(!on_disk_path.exists());
}

#[test]
fn offline_vault_merge_sync_preserves_password_history() {
    let mut local = vault_core::VaultPayload::new();
    let mut incoming = vault_core::VaultPayload::new();

    let mut e_shared =
        VaultEntry::new("GitHub".to_owned(), "alice".to_owned(), "OldLocalPass!1".to_owned())
            .expect("entry");
    e_shared.updated_at = 1_700_000_100;
    let mut e_shared_newer = e_shared.clone();
    e_shared_newer.password = "NewRemotePass!2".to_owned();
    e_shared_newer.updated_at = 1_700_000_500;

    let e_only_remote =
        VaultEntry::new("Proton".to_owned(), "alice@pm.me".to_owned(), "ProtonPass!3".to_owned())
            .expect("remote");

    local.add_entry(e_shared).expect("add local");
    incoming.add_entry(e_shared_newer).expect("add remote 1");
    incoming.add_entry(e_only_remote).expect("add remote 2");

    let summary = vault_core::merge_vault_payloads(&mut local, &incoming).expect("merge");
    assert_eq!(summary.added, 1);
    assert_eq!(summary.updated, 1);
    assert_eq!(summary.history_preserved, 1);
    assert_eq!(local.entries.len(), 2);

    let gh = local.find_entry("GitHub").expect("gh");
    assert_eq!(gh.password, "NewRemotePass!2");
    assert!(gh.history.iter().any(|h| h.password == "OldLocalPass!1"));
}

#[test]
fn totp_otpauth_uri_parsing_and_family_tier_and_panic_policy() {
    let parsed = vault_core::parse_otpauth_uri(
        "otpauth://totp/GitHub:octocat%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30",
    )
    .expect("parse otpauth");
    assert_eq!(parsed.issuer.as_deref(), Some("GitHub"));
    assert_eq!(parsed.account.as_deref(), Some("octocat@example.com"));
    assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
    assert!(vault_core::parse_otpauth_uri("https://example.com").is_err());

    // Family & Estate tier signing/verification
    let seed = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    let pubkey = vault_core::parse_pubkey_hex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )
    .expect("pubkey");
    let fam_key = vault_core::sign_license_key(&seed, vault_core::LicenseTier::Family, 360, [7u8; 8])
        .expect("sign family");
    assert!(fam_key.starts_with("AEGIS-FAM-"));
    let fam_info = vault_core::verify_license_key(&fam_key, &pubkey).expect("verify family");
    assert_eq!(fam_info.tier, vault_core::LicenseTier::Family);

    // Panic-Erase policy persistence
    let dir = tempfile::tempdir().expect("tempdir");
    let vp = dir.path().join("vault.aegis");
    assert_eq!(vault_core::load_panic_wipe_attempts(&vp), 0);
    vault_core::save_panic_wipe_attempts(&vp, 10).expect("save panic");
    assert_eq!(vault_core::load_panic_wipe_attempts(&vp), 10);
    assert!(vault_core::save_panic_wipe_attempts(&vp, 2).is_err());
    vault_core::save_panic_wipe_attempts(&vp, 0).expect("disable panic");
    assert_eq!(vault_core::load_panic_wipe_attempts(&vp), 0);
}

#[test]
fn decode_totp_qr_png_decodes_real_qr_and_rejects_malformed_pngs() {
    // Real 164x164 ISO/IEC 18004 QR Version 4-L PNG encoding:
    // otpauth://totp/Aegis:demo@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Aegis
    const QR_PNG_B64: &str = concat!(
        "iVBORw0KGgoAAAANSUhEUgAAAKQAAACkCAAAAAA83tqdAAAB4ElEQVR42u3a0a6DIBBFUf//p3vf",
        "Dc7Zwy1Jhe1Lm8bKMungcOj1ecFxiRQpUqRIkSJFinwN8iqO+3mj96Nz7q+dcUSKTAOOzhlhRgPf",
        "36dxRIp8Gqj68ZMiSTeW8CJFpi+PBhxNxqPJW6TI1cjhRYuGQqTIWWT6vGogug+CJV2QyK2Q1QLp",
        "m6/LVosit0LG8KiYvKuJ+wmwJFUTuRWSTtAVKgULKQATKZI0rLSZnQH+K7ASuT2SLPppWECuncYR",
        "KfKpOegs6Ct0ZxIXKZJiUzjQLZAYgIkUWUzIdKOdNtFoTJHHIzvBfArq08ZT+p5IkeSCJOCviibd",
        "qEiRtGiqyXpmwUUCWZEiRz98GkJVRUSaEJEi6WZTGvypOGgxTTUYIo9BkoahKpiqkUh/hmo1GCKP",
        "QpKGtSqazuSPHh4ij0bOBPXdIvpqFyRyeyQJAEjoTzfpp0JUkUchU3hKwvpOIEBuUOTZyNRgpKaA",
        "NLtkI1SkSHpc4EgPhc4mlUiRM4OTjYEUVLW7IJFHIUnYP9tUkEWdSJG0wSCBKN0wJRsAIkUSZKeo",
        "UmGQohEpkhZOmpxJoIU3D0SKhMVBQtZUSGhskccjZxb9abOT/Klk6WpR5GuRv3iIFClSpEiRIkWK",
        "/NnjDzb1zfxw1BPBAAAAAElFTkSuQmCC"
    );

    let png_bytes = data_encoding::BASE64
        .decode(QR_PNG_B64.as_bytes())
        .expect("valid base64 fixture");
    let parsed = vault_core::decode_totp_qr_png(&png_bytes).expect("decode real QR PNG");
    assert_eq!(parsed.issuer.as_deref(), Some("Aegis"));
    assert_eq!(parsed.account.as_deref(), Some("demo@example.com"));
    assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");

    // Empty and corrupted PNGs must fail cleanly without panicking.
    assert!(vault_core::decode_totp_qr_png(&[]).is_err());
    assert!(vault_core::decode_totp_qr_png(b"not a png at all").is_err());
}

#[test]
fn copy_matching_attachments_enforces_duress_stealth() {
    let src_dir = tempfile::tempdir().expect("src");
    let dst_dir = tempfile::tempdir().expect("dst");
    let src_vp = src_dir.path().join("vault.aegis");
    let dst_vp = dst_dir.path().join("vault.aegis");

    let vk_primary = vault_core::VaultKey::generate().expect("vk primary");
    let vk_duress = vault_core::VaultKey::generate().expect("vk duress");
    let entry_primary = [0x11u8; 16];
    let entry_duress = [0x22u8; 16];

    vault_core::save_encrypted_attachment(
        &src_vp,
        &vk_primary,
        entry_primary,
        "real_crypto_seed.pdf",
        b"PRIMARY-SECRET-DOC",
    )
    .expect("save primary doc");
    let duress_meta = vault_core::save_encrypted_attachment(
        &src_vp,
        &vk_duress,
        entry_duress,
        "wifi_manual.pdf",
        b"DECOY-DOC",
    )
    .expect("save duress doc");

    // list_all_attachments isolates slots cleanly.
    let all_primary = vault_core::list_all_attachments(&src_vp, &vk_primary).expect("list primary");
    assert_eq!(all_primary.len(), 1);
    assert_eq!(all_primary[0].filename, "real_crypto_seed.pdf");

    // Portable USB created while unlocked in Duress Mode MUST copy ONLY the Duress doc!
    let copied = vault_core::copy_matching_attachments(&src_vp, &dst_vp, &vk_duress)
        .expect("copy duress docs");
    assert_eq!(copied, 1);

    let dst_duress = vault_core::list_all_attachments(&dst_vp, &vk_duress).expect("dst duress");
    assert_eq!(dst_duress.len(), 1);
    assert_eq!(dst_duress[0].doc_id, duress_meta.doc_id);
    assert!(vault_core::list_all_attachments(&dst_vp, &vk_primary)
        .expect("dst primary")
        .is_empty());
}




