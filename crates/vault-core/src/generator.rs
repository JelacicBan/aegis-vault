use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::secrets::fill_random;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?/~";

/// Embedded official EFF Large Wordlist (7,776 words, ~12.925 bits/word).
const EFF_LARGE_WORDLIST_RAW: &str = include_str!("../assets/eff_large_wordlist.txt");

static EFF_WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

fn eff_wordlist() -> &'static [&'static str] {
    EFF_WORDS.get_or_init(|| {
        EFF_LARGE_WORDLIST_RAW
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1))
            .collect()
    })
}

/// Configuration for CSPRNG character-based password generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct GeneratorOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

/// Returns a uniform random `usize` in `0..upper` using CSPRNG rejection sampling (zero modulo bias).
fn random_index(upper: usize) -> Result<usize, VaultError> {
    if upper == 0 {
        return Err(VaultError::InvalidGeneratorOptions(
            "empty character pool".to_owned(),
        ));
    }
    if upper == 1 {
        return Ok(0);
    }
    let upper_u64 = u64::try_from(upper)
        .map_err(|_| VaultError::InvalidGeneratorOptions("pool too large".to_owned()))?;
    let limit = u64::MAX - (u64::MAX % upper_u64);
    let mut buf = [0u8; 8];
    loop {
        fill_random(&mut buf)?;
        let val = u64::from_le_bytes(buf);
        if val < limit {
            let idx = usize::try_from(val % upper_u64)
                .map_err(|_| VaultError::RngFailed)?;
            return Ok(idx);
        }
    }
}

/// Generates a CSPRNG password with length in `12..=128`, guaranteeing at least one character
/// from each enabled character set and Fisher-Yates shuffling without modulo bias.
pub fn generate_password(options: GeneratorOptions) -> Result<Zeroizing<String>, VaultError> {
    if !(12..=128).contains(&options.length) {
        return Err(VaultError::InvalidGeneratorOptions(format!(
            "length must be between 12 and 128 (got {})",
            options.length
        )));
    }

    let mut sets: Vec<&[u8]> = Vec::with_capacity(4);
    if options.lowercase {
        sets.push(LOWERCASE);
    }
    if options.uppercase {
        sets.push(UPPERCASE);
    }
    if options.digits {
        sets.push(DIGITS);
    }
    if options.symbols {
        sets.push(SYMBOLS);
    }
    if sets.is_empty() {
        return Err(VaultError::InvalidGeneratorOptions(
            "at least one character set must be enabled".to_owned(),
        ));
    }

    let mut pool = Vec::with_capacity(96);
    for set in &sets {
        pool.extend_from_slice(set);
    }

    let mut chars = Zeroizing::new(Vec::with_capacity(options.length));
    // Guarantee at least one character from each enabled set.
    for set in &sets {
        let idx = random_index(set.len())?;
        chars.push(set[idx]);
    }
    // Fill remaining positions from the combined pool.
    while chars.len() < options.length {
        let idx = random_index(pool.len())?;
        chars.push(pool[idx]);
    }

    // Unbiased Fisher-Yates shuffle.
    for i in (1..chars.len()).rev() {
        let j = random_index(i + 1)?;
        chars.swap(i, j);
    }

    let password = String::from_utf8(chars.to_vec()).map_err(|_| VaultError::RngFailed)?;
    Ok(Zeroizing::new(password))
}

/// Generates a Diceware passphrase from the official EFF Large Wordlist (7,776 words).
///
/// Enforces `word_count` in `5..=24` (default recommendation: 6 words = ~77.5 bits of entropy).
pub fn generate_diceware_passphrase(
    word_count: usize,
    separator: &str,
) -> Result<Zeroizing<String>, VaultError> {
    if !(5..=24).contains(&word_count) {
        return Err(VaultError::InvalidGeneratorOptions(format!(
            "diceware word count must be between 5 and 24 (got {word_count})"
        )));
    }

    let words = eff_wordlist();
    if words.len() != 7_776 {
        return Err(VaultError::InvalidGeneratorOptions(
            "embedded EFF wordlist integrity check failed".to_owned(),
        ));
    }

    let mut out = Zeroizing::new(String::with_capacity(word_count * 9));
    for i in 0..word_count {
        if i > 0 {
            out.push_str(separator);
        }
        let idx = random_index(words.len())?;
        out.push_str(words[idx]);
    }
    Ok(out)
}
