//! Pure-Rust GF(256) Shamir's Secret Sharing (`M-of-N` Family & Estate Recovery).
//!
//! Splits the 128-bit `SecretKey` into `N` shares (`2..=10`) such that:
//! - Any `M` (`2..=N`, default `2-of-3`) shares reconstruct the exact 128-bit `SecretKey`.
//! - Any `M - 1` (or fewer) shares reveal mathematically 0 bits of information.
//! - Uses constant-time GF(256) arithmetic over the AES/Rijndael irreducible polynomial
//!   `x^8 + x^4 + x^3 + x + 1` (`0x11B`) with NO secret-dependent lookup tables.
//! - Each formatted share carries a 32-bit SHA-256 integrity tag to catch human typos.

use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::secrets::{fill_random, SecretKey};

const SHARE_PREFIX: &str = "AEGIS-SHR";
const SHARE_CHECKSUM_DOMAIN: &[u8] = b"AEGIS-SHAMIR-V1";

/// A single printable Shamir share of the 128-bit Secret Key.
#[derive(Clone)]
pub struct ShamirShare {
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    pub formatted: String,
}

/// Constant-time multiplication in GF(256) modulo `0x11B` (`x^8 + x^4 + x^3 + x + 1`).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi_bit = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1B & hi_bit);
        b >>= 1;
    }
    p
}

/// Constant-time multiplicative inverse in GF(256) via Fermat's Little Theorem (`a^254`).
fn gf_inv(a: u8) -> u8 {
    // 254 = 0b1111_1110 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    let mut result: u8 = 1;
    let mut base = a;
    let mut exp: u8 = 254;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(exp & 1);
        let prod = gf_mul(result, base);
        result = (prod & mask) | (result & !mask);
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

fn gf_div(a: u8, b: u8) -> Result<u8, VaultError> {
    if b == 0 {
        return Err(VaultError::InvalidFormat(
            "duplicate or zero Shamir share index".to_owned(),
        ));
    }
    Ok(gf_mul(a, gf_inv(b)))
}

fn compute_share_tag(threshold: u8, total: u8, index: u8, payload: &[u8; 16]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(SHARE_CHECKSUM_DOMAIN);
    h.update([threshold, total, index]);
    h.update(payload);
    let digest = h.finalize();
    let mut tag = [0u8; 4];
    tag.copy_from_slice(&digest[..4]);
    tag
}

/// Splits a 128-bit `SecretKey` into `total` shares with reconstruction threshold `threshold`.
pub fn split_secret_key(
    secret_key: &SecretKey,
    threshold: u8,
    total: u8,
) -> Result<Vec<ShamirShare>, VaultError> {
    if threshold < 2 || total < threshold || total > 10 {
        return Err(VaultError::InvalidFormat(
            "Shamir parameters must satisfy 2 <= threshold <= total <= 10".to_owned(),
        ));
    }

    let secret = secret_key.as_bytes();
    let degree = usize::from(threshold - 1);
    let mut coeffs = Zeroizing::new(vec![0u8; 16 * degree]);
    fill_random(&mut coeffs)?;

    let mut shares = Vec::with_capacity(usize::from(total));

    for idx in 1..=total {
        let mut y_bytes = Zeroizing::new([0u8; 16]);
        for byte_pos in 0..16 {
            // Evaluate polynomial P(x) = s + c1*x + c2*x^2 + ... via Horner's method.
            let mut acc = 0u8;
            for d in (0..degree).rev() {
                acc = gf_mul(acc, idx) ^ coeffs[byte_pos * degree + d];
            }
            acc = gf_mul(acc, idx) ^ secret[byte_pos];
            y_bytes[byte_pos] = acc;
        }

        let tag = compute_share_tag(threshold, total, idx, &y_bytes);
        let mut raw = Zeroizing::new([0u8; 20]);
        raw[..16].copy_from_slice(&y_bytes[..]);
        raw[16..20].copy_from_slice(&tag);
        let b32 = Zeroizing::new(BASE32_NOPAD.encode(&raw[..]));

        // Group into readable 4-char blocks: AEGIS-SHR-2OF3-1-XXXX-XXXX-...
        let grouped = Zeroizing::new(
            b32.as_bytes()
                .chunks(4)
                .map(|c| std::str::from_utf8(c).unwrap_or(""))
                .collect::<Vec<_>>()
                .join("-"),
        );

        shares.push(ShamirShare {
            index: idx,
            threshold,
            total,
            formatted: format!("{SHARE_PREFIX}-{threshold}OF{total}-{idx}-{}", grouped.as_str()),
        });
    }

    Ok(shares)
}

struct ParsedShare {
    index: u8,
    threshold: u8,
    total: u8,
    bytes: Zeroizing<[u8; 16]>,
}

fn parse_share(raw: &str) -> Result<ParsedShare, VaultError> {
    let clean = Zeroizing::new(raw.trim().to_ascii_uppercase());
    let parts: Vec<&str> = clean.split('-').collect();
    if parts.len() < 5 || parts[0] != "AEGIS" || parts[1] != "SHR" {
        return Err(VaultError::InvalidFormat(
            "invalid Shamir share prefix (expected AEGIS-SHR-...)".to_owned(),
        ));
    }

    let mut m_of_n = parts[2].split("OF");
    let threshold = m_of_n
        .next()
        .and_then(|s| s.parse::<u8>().ok())
        .ok_or_else(|| VaultError::InvalidFormat("invalid Shamir M-of-N header".to_owned()))?;
    let total = m_of_n
        .next()
        .and_then(|s| s.parse::<u8>().ok())
        .ok_or_else(|| VaultError::InvalidFormat("invalid Shamir M-of-N header".to_owned()))?;
    if threshold < 2 || total < threshold || total > 10 {
        return Err(VaultError::InvalidFormat(
            "Shamir M-of-N out of supported range".to_owned(),
        ));
    }

    let index = parts[3]
        .parse::<u8>()
        .map_err(|_| VaultError::InvalidFormat("invalid Shamir share index".to_owned()))?;
    if index == 0 || index > total {
        return Err(VaultError::InvalidFormat(
            "Shamir share index out of range".to_owned(),
        ));
    }

    let b32_body = Zeroizing::new(parts[4..].concat());
    let decoded = Zeroizing::new(
        BASE32_NOPAD
            .decode(b32_body.as_bytes())
            .map_err(|_| VaultError::InvalidFormat("invalid Base32 in Shamir share".to_owned()))?,
    );
    if decoded.len() != 20 {
        return Err(VaultError::InvalidFormat(
            "invalid Shamir share length".to_owned(),
        ));
    }

    let mut payload = Zeroizing::new([0u8; 16]);
    payload.copy_from_slice(&decoded[..16]);
    let expected_tag = compute_share_tag(threshold, total, index, &payload);
    if decoded[16..20] != expected_tag {
        return Err(VaultError::InvalidFormat(
            "Shamir share checksum mismatch (typo or corrupted share)".to_owned(),
        ));
    }

    Ok(ParsedShare {
        index,
        threshold,
        total,
        bytes: payload,
    })
}

/// Reconstructs the 128-bit `SecretKey` from at least `M` valid Shamir shares via Lagrange interpolation at `x = 0`.
pub fn combine_secret_key_shares(raw_shares: &[String]) -> Result<SecretKey, VaultError> {
    if raw_shares.len() < 2 {
        return Err(VaultError::InvalidFormat(
            "at least 2 Shamir shares are required".to_owned(),
        ));
    }

    let mut parsed = Vec::with_capacity(raw_shares.len());
    for raw in raw_shares {
        parsed.push(parse_share(raw)?);
    }

    let threshold = parsed[0].threshold;
    let total = parsed[0].total;
    if parsed.len() < usize::from(threshold) {
        return Err(VaultError::InvalidFormat(format!(
            "need at least {threshold} shares (only {} provided)",
            parsed.len()
        )));
    }

    // Check uniform parameters and strictly distinct indices.
    for i in 0..parsed.len() {
        if parsed[i].threshold != threshold || parsed[i].total != total {
            return Err(VaultError::InvalidFormat(
                "Shamir shares belong to incompatible M-of-N sets".to_owned(),
            ));
        }
        for j in (i + 1)..parsed.len() {
            if parsed[i].index == parsed[j].index {
                return Err(VaultError::InvalidFormat(format!(
                    "duplicate Shamir share #{}",
                    parsed[i].index
                )));
            }
        }
    }

    let active = &parsed[..usize::from(threshold)];
    let mut recovered = [0u8; 16];

    for (i, si) in active.iter().enumerate() {
        // Lagrange basis L_i(0) = prod_{j != i} (x_j / (x_j ^ x_i)) in GF(256).
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in active.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf_mul(num, sj.index);
            den = gf_mul(den, sj.index ^ si.index);
        }
        let lagrange = gf_div(num, den)?;
        for (byte_pos, rec_byte) in recovered.iter_mut().enumerate() {
            *rec_byte ^= gf_mul(si.bytes[byte_pos], lagrange);
        }
    }

    Ok(SecretKey::from_bytes(&mut recovered))
}
