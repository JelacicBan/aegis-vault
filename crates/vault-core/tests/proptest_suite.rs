use proptest::prelude::*;
use vault_core::{
    generate_diceware_passphrase, generate_password, GeneratorOptions, KdfParams, RecoverySlot,
    SecondaryKeySlot, VaultFile, VaultHeader, VaultPayload, VAULT_VERSION,
};

fn arb_kdf_params() -> impl Strategy<Value = KdfParams> {
    (65_536u32..=262_144u32, 3u32..=12u32, 4u32..=8u32).prop_map(
        |(memory_kib, iterations, parallelism)| KdfParams {
            memory_kib,
            iterations,
            parallelism,
        },
    )
}

proptest! {
    #[test]
    fn vault_file_parser_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..8192)) {
        let _ = VaultFile::from_bytes(&data);
    }

    #[test]
    fn vault_file_serialization_roundtrips(
        vault_id in any::<[u8; 16]>(),
        key_generation in 1u64..1000u64,
        kdf_params in arb_kdf_params(),
        kdf_salt in any::<[u8; 32]>(),
        wrap_nonce in any::<[u8; 24]>(),
        wrapped_vk_a in any::<[u8; 32]>(),
        wrapped_vk_b in any::<[u8; 16]>(),
        payload_nonce in any::<[u8; 24]>(),
        has_recovery in any::<bool>(),
        payload_ciphertext in proptest::collection::vec(any::<u8>(), 16..512),
        secondary_ciphertext in proptest::collection::vec(any::<u8>(), 16..512),
    ) {
        let mut wrapped_vk = [0u8; 48];
        wrapped_vk[..32].copy_from_slice(&wrapped_vk_a);
        wrapped_vk[32..].copy_from_slice(&wrapped_vk_b);

        let recovery_slot = if has_recovery {
            Some(RecoverySlot {
                salt: kdf_salt,
                nonce: wrap_nonce,
                wrapped_vk,
            })
        } else {
            None
        };

        let secondary_slot = SecondaryKeySlot {
            kdf_salt,
            wrap_nonce,
            wrapped_vk,
            payload_nonce,
        };

        let file = VaultFile {
            version: VAULT_VERSION,
            header: VaultHeader {
                vault_id,
                key_generation,
                kdf_params,
                kdf_salt,
                wrap_nonce,
                wrapped_vk,
                payload_nonce,
                recovery_slot,
            },
            secondary_slot: Some(secondary_slot),
            payload_ciphertext,
            secondary_ciphertext,
        };

        let encoded = file.to_bytes().expect("serialize");
        let decoded = VaultFile::from_bytes(&encoded).expect("deserialize");
        prop_assert_eq!(file, decoded);
    }

    #[test]
    fn payload_postcard_roundtrip(
        title in ".{0,64}",
        username in ".{0,64}",
        password in ".{0,128}",
        favorite in any::<bool>(),
    ) {
        let mut payload = VaultPayload::new();
        let mut entry = vault_core::VaultEntry::new(title, username, password).expect("entry");
        entry.favorite = favorite;
        payload.add_entry(entry).expect("add");

        let bytes = postcard::to_allocvec(&payload).expect("encode");
        let (decoded, rest): (VaultPayload, &[u8]) =
            postcard::take_from_bytes(&bytes).expect("decode");
        prop_assert!(rest.is_empty());
        prop_assert_eq!(payload, decoded);
    }

    #[test]
    fn generator_respects_length_and_charset_invariants(
        length in 12usize..=128usize,
        lowercase in any::<bool>(),
        uppercase in any::<bool>(),
        digits in any::<bool>(),
        symbols in any::<bool>(),
    ) {
        let opts = GeneratorOptions {
            length,
            lowercase,
            uppercase,
            digits,
            symbols,
        };
        let res = generate_password(opts);
        if !lowercase && !uppercase && !digits && !symbols {
            prop_assert!(res.is_err());
        } else {
            let pw = res.expect("generate");
            prop_assert_eq!(pw.len(), length);
            if lowercase {
                prop_assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
            }
            if uppercase {
                prop_assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
            }
            if digits {
                prop_assert!(pw.chars().any(|c| c.is_ascii_digit()));
            }
            if symbols {
                prop_assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
            }
        }
    }

    #[test]
    fn diceware_generator_respects_word_count(words in 5usize..=24usize) {
        // Use space separator because the official EFF Large Wordlist includes hyphenated words (e.g. `yo-yo`).
        let phrase = generate_diceware_passphrase(words, " ").expect("diceware");
        let parts: Vec<&str> = phrase.split(' ').collect();
        prop_assert_eq!(parts.len(), words);
        for w in parts {
            prop_assert!(!w.is_empty());
        }
    }
}
