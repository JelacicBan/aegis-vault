//! Official specification test vectors for:
//! - RFC 9106 (Argon2id)
//! - draft-irtf-cfrg-xchacha-03 Section A.3.1 (XChaCha20-Poly1305)
//! - RFC 5869 Section A.1 (HKDF-SHA256)
//! - RFC 6238 Appendix B (TOTP SHA-1)

use argon2::{Algorithm, Argon2, AssociatedData, Params, ParamsBuilder, Version};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use sha2::Sha256;
use vault_core::crypto::{aead_decrypt, aead_encrypt, derive_argon2id_unchecked_bounds};
use vault_core::totp::generate_totp_code;

#[test]
fn rfc9106_argon2id_official_test_vector() {
    // RFC 9106 Section 5.3 — Argon2id test vector:
    // p = 4, T = 32, m = 32 KiB, t = 3, v = 0x13
    // Password = 32 bytes of 0x01
    // Salt     = 16 bytes of 0x02
    // Secret   = 8 bytes of 0x03
    // Assoc    = 12 bytes of 0x04
    let password = [0x01u8; 32];
    let salt = [0x02u8; 16];
    let secret = [0x03u8; 8];
    let ad = [0x04u8; 12];

    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(&ad).expect("ad"))
        .build()
        .expect("rfc9106 params");
    let argon2 = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params)
        .expect("argon2 with secret");
    let mut tag = [0u8; 32];
    argon2
        .hash_password_into(&password, &salt, &mut tag)
        .expect("hash");

    assert_eq!(
        HEXLOWER.encode(&tag),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );

    // Also verify our wrapper `derive_argon2id_unchecked_bounds` against Argon2id v0x13 reference
    // (password = "password", salt = "somesalt", m = 64, t = 2, p = 1 -> 32-byte tag).
    let derived =
        derive_argon2id_unchecked_bounds(b"password", b"somesalt", 64, 2, 1).expect("derive");
    let direct_params = Params::new(64, 2, 1, Some(32)).expect("params");
    let mut direct_out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, direct_params)
        .hash_password_into(b"password", b"somesalt", &mut direct_out)
        .expect("direct");
    assert_eq!(derived.as_slice(), &direct_out);
}

#[test]
fn draft_irtf_cfrg_xchacha_03_section_a31_test_vector() {
    // Official XChaCha20-Poly1305 AEAD Test Vector from draft-irtf-cfrg-xchacha-03 Section A.3.1
    let key: [u8; 32] = HEXLOWER
        .decode(b"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        .expect("key")
        .try_into()
        .expect("32B");
    let nonce: [u8; 24] = HEXLOWER
        .decode(b"404142434445464748494a4b4c4d4e4f5051525354555657")
        .expect("nonce")
        .try_into()
        .expect("24B");
    let aad = HEXLOWER
        .decode(b"50515253c0c1c2c3c4c5c6c7")
        .expect("aad");
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    let expected_ct_and_tag = concat!(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
        "21f9664c97637da9768812f615c68b13b52e",
        // 16-byte Poly1305 Tag:
        "c0875924c1c7987947deafd8780acf49"
    );

    let ct = aead_encrypt(&key, &nonce, plaintext, &aad).expect("encrypt");
    assert_eq!(HEXLOWER.encode(&ct), expected_ct_and_tag);

    let decrypted = aead_decrypt(&key, &nonce, &ct, &aad).expect("decrypt");
    assert_eq!(decrypted.as_slice(), plaintext);
}

#[test]
fn rfc5869_hkdf_sha256_case1_test_vector() {
    let ikm = HEXLOWER
        .decode(b"0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        .expect("ikm");
    let salt = HEXLOWER
        .decode(b"000102030405060708090a0b0c")
        .expect("salt");
    let info = HEXLOWER.decode(b"f0f1f2f3f4f5f6f7f8f9").expect("info");

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; 42];
    hk.expand(&info, &mut okm).expect("expand");

    assert_eq!(
        HEXLOWER.encode(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

#[test]
fn rfc6238_totp_sha1_test_vector() {
    // RFC 6238 Appendix B SHA-1 secret = "12345678901234567890" -> Base32:
    let secret_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    // At T = 59s, RFC 6238 8-digit code is 94287082 -> 6-digit code is 287082.
    let (code_59, rem_59) = generate_totp_code(secret_b32, 59).expect("totp 59");
    assert_eq!(code_59.as_str(), "287082");
    assert_eq!(rem_59, 1);

    // At T = 1111111109s, RFC 6238 8-digit code is 07081804 -> 6-digit code is 081804.
    let (code_2, _) = generate_totp_code(secret_b32, 1_111_111_109).expect("totp 2");
    assert_eq!(code_2.as_str(), "081804");
}
