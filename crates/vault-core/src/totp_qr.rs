//! Offline 2FA / TOTP `otpauth://` URI parser & PNG QR-Code scanner.
//!
//! Completely offline, `#![forbid(unsafe_code)]`, with strict size limits (4 MiB max image).

use std::io::Cursor;

use serde::Serialize;

use crate::error::VaultError;
use crate::totp::validate_totp_secret;

/// Maximum PNG image size accepted for local QR decoding (4 MiB).
pub const MAX_QR_IMAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum image dimension in pixels (4096x4096) to prevent decompression bombs.
const MAX_QR_DIMENSION: u32 = 4096;

/// Parsed TOTP provisioning parameters extracted from an `otpauth://totp/...` URI or QR code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParsedTotpUri {
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub secret: String,
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                #[allow(clippy::cast_possible_truncation)]
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses an `otpauth://totp/<label>?secret=<BASE32>&issuer=<ISSUER>` provisioning URI.
pub fn parse_otpauth_uri(uri: &str) -> Result<ParsedTotpUri, VaultError> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("otpauth://totp/")
        .or_else(|| trimmed.strip_prefix("OTPAUTH://TOTP/"))
        .ok_or_else(|| {
            VaultError::TotpError(
                "expected otpauth://totp/... URI".to_owned(),
            )
        })?;

    let (label_raw, query_raw) = rest.split_once('?').ok_or_else(|| {
        VaultError::TotpError("missing ?secret= query in otpauth URI".to_owned())
    })?;

    let label = percent_decode(label_raw);
    let (mut issuer, account) = if let Some((iss, acc)) = label.split_once(':') {
        (
            Some(iss.trim().to_owned()).filter(|s| !s.is_empty()),
            Some(acc.trim().to_owned()).filter(|s| !s.is_empty()),
        )
    } else {
        (
            None,
            Some(label.trim().to_owned()).filter(|s| !s.is_empty()),
        )
    };

    let mut secret: Option<String> = None;
    for pair in query_raw.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let key_lc = k.trim().to_ascii_lowercase();
        let val = percent_decode(v.trim());
        match key_lc.as_str() {
            "secret" if !val.is_empty() => {
                secret = Some(val.to_ascii_uppercase());
            }
            "issuer" if !val.is_empty() => {
                issuer = Some(val);
            }
            _ => {}
        }
    }

    let secret = secret.ok_or_else(|| {
        VaultError::TotpError("no secret parameter in otpauth URI".to_owned())
    })?;
    validate_totp_secret(&secret)?;

    Ok(ParsedTotpUri {
        issuer,
        account,
        secret,
    })
}

/// Decodes a QR code from raw PNG image bytes completely offline and parses its `otpauth://totp/` URI.
pub fn decode_totp_qr_png(png_bytes: &[u8]) -> Result<ParsedTotpUri, VaultError> {
    if png_bytes.is_empty() || png_bytes.len() > MAX_QR_IMAGE_BYTES {
        return Err(VaultError::TotpError(
            "QR PNG image empty or larger than 4 MiB".to_owned(),
        ));
    }

    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| VaultError::TotpError(format!("invalid PNG image: {e}")))?;

    let info = reader.info();
    if info.width == 0
        || info.height == 0
        || info.width > MAX_QR_DIMENSION
        || info.height > MAX_QR_DIMENSION
    {
        return Err(VaultError::TotpError(
            "QR PNG dimensions exceed safety limits (max 4096x4096)".to_owned(),
        ));
    }

    let width = info.width as usize;
    let height = info.height as usize;
    let color_type = info.color_type;

    let buf_size = reader.output_buffer_size().ok_or_else(|| {
        VaultError::TotpError("unsupported PNG buffer size".to_owned())
    })?;
    if buf_size > 64 * 1024 * 1024 {
        return Err(VaultError::TotpError(
            "decoded PNG exceeds 64 MiB safety limit".to_owned(),
        ));
    }

    let mut buf = vec![0u8; buf_size];
    let frame = reader
        .next_frame(&mut buf)
        .map_err(|e| VaultError::TotpError(format!("PNG decode error: {e}")))?;
    let pixels = &buf[..frame.buffer_size()];

    let mut gray = Vec::with_capacity(width * height);
    match color_type {
        png::ColorType::Grayscale => {
            gray.extend_from_slice(&pixels[..pixels.len().min(width * height)]);
        }
        png::ColorType::GrayscaleAlpha => {
            for &[g, a_byte] in pixels.as_chunks::<2>().0 {
                // Blend transparent pixels onto white background so dark QR modules stay readable.
                let a = u16::from(a_byte);
                let blended = (u16::from(g) * a + 255 * (255 - a)) / 255;
                #[allow(clippy::cast_possible_truncation)]
                gray.push(blended as u8);
            }
        }
        png::ColorType::Rgb => {
            for &[r, g, b] in pixels.as_chunks::<3>().0 {
                let luma = (77 * u16::from(r) + 150 * u16::from(g) + 29 * u16::from(b)) >> 8;
                #[allow(clippy::cast_possible_truncation)]
                gray.push(luma as u8);
            }
        }
        png::ColorType::Rgba => {
            for &[r, g, b, a_byte] in pixels.as_chunks::<4>().0 {
                let a = u16::from(a_byte);
                let luma = (77 * u16::from(r) + 150 * u16::from(g) + 29 * u16::from(b)) >> 8;
                let blended = (luma * a + 255 * (255 - a)) / 255;
                #[allow(clippy::cast_possible_truncation)]
                gray.push(blended as u8);
            }
        }
        png::ColorType::Indexed => {
            return Err(VaultError::TotpError(
                "unsupported indexed PNG format".to_owned(),
            ));
        }
    }

    if gray.len() < width * height {
        return Err(VaultError::TotpError(
            "truncated PNG image data".to_owned(),
        ));
    }

    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
        gray[y * width + x]
    });
    let grids = prepared.detect_grids();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            if let Ok(parsed) = parse_otpauth_uri(&content) {
                return Ok(parsed);
            }
        }
    }

    Err(VaultError::TotpError(
        "no valid 2FA/TOTP QR code found in PNG image".to_owned(),
    ))
}
