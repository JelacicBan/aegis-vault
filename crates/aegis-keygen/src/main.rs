//! Private seller CLI for generating Ed25519 keypairs and issuing offline Aegis Vault Pro
//! license keys (`AEGIS-PRO-...` / `AEGIS-TEAM-...`) for Lemon Squeezy / Gumroad batches.
//!
//! SECURITY: NEVER commit your generated `aegis-issuer.secret` private seed to Git!
//! Only embed the resulting `AEGIS_LICENSE_PUBKEY_HEX` public key in release builds.

#![forbid(unsafe_code)]
#![deny(warnings)]

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use data_encoding::HEXLOWER;
use ed25519_dalek::SigningKey;
use vault_core::{
    active_license_pubkey, current_license_day, fill_random, parse_pubkey_hex, sign_license_key,
    verify_license_key, LicenseTier,
};
use vault_os::{create_private_file, install_secure_panic_hook};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "aegis-keygen",
    version,
    about = "Private Ed25519 offline license issuer for Aegis Vault Pro"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum TierArg {
    Pro,
    Family,
    Team,
}

impl From<TierArg> for LicenseTier {
    fn from(v: TierArg) -> Self {
        match v {
            TierArg::Pro => Self::ProLifetime,
            TierArg::Family => Self::Family,
            TierArg::Team => Self::Team,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generates a new Ed25519 issuer keypair. Keep the secret file offline!
    InitKeypair {
        /// Destination path for the private 32-byte hex seed (created with 0600 / owner-only ACL).
        #[arg(short, long, default_value = "aegis-issuer.secret")]
        out: PathBuf,
    },
    /// Issues one or more signed offline license keys (ready to upload to Lemon Squeezy / Gumroad).
    Issue {
        /// Path to your private `aegis-issuer.secret` file.
        #[arg(short, long)]
        secret: PathBuf,
        /// Number of unique license keys to generate (1..=10000).
        #[arg(short, long, default_value_t = 1)]
        count: usize,
        /// License tier.
        #[arg(short, long, value_enum, default_value_t = TierArg::Pro)]
        tier: TierArg,
        /// Optional output file (one key per line); prints to stdout if omitted.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Verifies and inspects an offline license key against a public key hex (or embedded key).
    Verify {
        /// License key (`AEGIS-PRO-...` or `AEGIS-TEAM-...`).
        key: String,
        /// Optional 64-char hex Ed25519 public key (defaults to build-embedded pubkey).
        #[arg(long)]
        pubkey: Option<String>,
    },
}

fn main() -> ExitCode {
    install_secure_panic_hook();
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("Error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::InitKeypair { out } => {
            let mut seed = Zeroizing::new([0u8; 32]);
            fill_random(seed.as_mut()).map_err(|e| e.to_string())?;
            let signing_key = SigningKey::from_bytes(&seed);
            let verifying_key = signing_key.verifying_key();
            let pub_hex = HEXLOWER.encode(verifying_key.as_bytes());
            let sec_hex = Zeroizing::new(format!("{}\n", HEXLOWER.encode(seed.as_slice())));

            let mut file = create_private_file(&out).map_err(|e| e.to_string())?;
            file.write_all(sec_hex.as_bytes())
                .map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;

            println!("Ed25519 issuer keypair generated successfully!");
            println!("  Private seed saved (KEEP OFFLINE!): {}", out.display());
            println!("  Public key (set as GitHub Actions repo variable AEGIS_LICENSE_PUBKEY_HEX):");
            println!("    {pub_hex}");
            Ok(())
        }
        Commands::Issue {
            secret,
            count,
            tier,
            out,
        } => {
            if count == 0 || count > 10_000 {
                return Err("count must be between 1 and 10,000".to_owned());
            }
            let seed = read_secret_seed(&secret)?;
            let signing_key = SigningKey::from_bytes(&seed);
            let pubkey = *signing_key.verifying_key().as_bytes();
            let day = current_license_day();
            let lic_tier: LicenseTier = tier.into();

            let mut keys = Vec::with_capacity(count);
            for _ in 0..count {
                let mut key_id = [0u8; 8];
                fill_random(&mut key_id).map_err(|e| e.to_string())?;
                let key = sign_license_key(&seed, lic_tier, day, key_id)
                    .map_err(|e| e.to_string())?;
                // Self-verify every issued key before outputting.
                let _ = verify_license_key(&key, &pubkey).map_err(|e| e.to_string())?;
                keys.push(key);
            }

            if let Some(out_path) = out {
                let mut file = create_private_file(&out_path).map_err(|e| e.to_string())?;
                for k in &keys {
                    writeln!(file, "{k}").map_err(|e| e.to_string())?;
                }
                file.sync_all().map_err(|e| e.to_string())?;
                println!("Wrote {} verified {} keys to {}", keys.len(), lic_tier.as_str(), out_path.display());
            } else {
                for k in &keys {
                    println!("{k}");
                }
            }
            Ok(())
        }
        Commands::Verify { key, pubkey } => {
            let pk = match pubkey {
                Some(hex) => parse_pubkey_hex(&hex).map_err(|e| e.to_string())?,
                None => active_license_pubkey(),
            };
            let info = verify_license_key(&key, &pk).map_err(|e| e.to_string())?;
            println!("VALID LICENSE KEY");
            println!("  Tier:       {}", info.tier.as_str());
            println!("  Key ID:     {}", info.key_id_hex);
            println!("  Issued Day: {} (since 2026-01-01)", info.issued_day);
            println!("  Version:    v{}", info.version);
            Ok(())
        }
    }
}

fn read_secret_seed(path: &PathBuf) -> Result<Zeroizing<[u8; 32]>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot read secret file: {e}"))?;
    if meta.len() > 256 {
        return Err("secret file exceeds expected size".to_owned());
    }
    let raw = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| format!("cannot read secret file: {e}"))?,
    );
    let clean = Zeroizing::new(raw.trim().to_ascii_lowercase());
    let decoded = Zeroizing::new(
        HEXLOWER
            .decode(clean.as_bytes())
            .map_err(|_| "secret file must contain 64 hex characters".to_owned())?,
    );
    if decoded.len() != 32 {
        return Err("secret seed must be exactly 32 bytes (64 hex chars)".to_owned());
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);
    Ok(seed)
}
