use serde::Serialize;

use crate::error::VaultError;
use crate::model::VaultEntry;

/// Supported CSV import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvImportFormat {
    /// Detect Bitwarden or `KeePass` CSV automatically from column headers.
    Auto,
    Bitwarden,
    KeePass,
}

/// Serializable plaintext export record (only used after explicit warning & double confirmation).
#[derive(Debug, Serialize)]
pub struct PlaintextExportEntry<'a> {
    pub title: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub url: Option<&'a str>,
    pub notes: Option<&'a str>,
    pub tags: &'a [String],
    pub totp_secret: Option<&'a str>,
    pub favorite: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl<'a> From<&'a VaultEntry> for PlaintextExportEntry<'a> {
    fn from(entry: &'a VaultEntry) -> Self {
        Self {
            title: &entry.title,
            username: &entry.username,
            password: &entry.password,
            url: entry.url.as_deref(),
            notes: entry.notes.as_deref(),
            tags: &entry.tags,
            totp_secret: entry.totp_secret.as_deref(),
            favorite: entry.favorite,
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        }
    }
}

/// Imports entries from a Bitwarden or `KeePass` CSV export.
///
/// Enforces a hard input size limit (32 MiB) to prevent memory exhaustion.
pub fn import_csv(
    csv_bytes: &[u8],
    format: CsvImportFormat,
) -> Result<Vec<VaultEntry>, VaultError> {
    const MAX_CSV_BYTES: usize = 32 * 1024 * 1024;
    if csv_bytes.len() > MAX_CSV_BYTES {
        return Err(VaultError::SizeLimitExceeded(
            "CSV file exceeds 32 MiB limit".to_owned(),
        ));
    }

    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(csv_bytes);

    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| VaultError::ImportError(format!("failed reading CSV headers: {e}")))?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();

    let resolved = match format {
        CsvImportFormat::Auto => detect_format(&headers)?,
        explicit => explicit,
    };

    let mut entries = Vec::new();
    for record_res in rdr.records() {
        let record = record_res
            .map_err(|e| VaultError::ImportError(format!("malformed CSV row: {e}")))?;
        let entry = match resolved {
            CsvImportFormat::Bitwarden => parse_bitwarden_row(&headers, &record)?,
            CsvImportFormat::KeePass => parse_keepass_row(&headers, &record)?,
            CsvImportFormat::Auto => unreachable!(),
        };
        if let Some(e) = entry {
            entries.push(e);
        }
    }

    Ok(entries)
}

fn detect_format(headers: &[String]) -> Result<CsvImportFormat, VaultError> {
    if headers.iter().any(|h| h == "login_username" || h == "login_password") {
        return Ok(CsvImportFormat::Bitwarden);
    }
    if headers
        .iter()
        .any(|h| h == "title" || h == "account" || h == "login name")
        && headers.iter().any(|h| h == "password")
    {
        return Ok(CsvImportFormat::KeePass);
    }
    Err(VaultError::ImportError(
        "could not auto-detect Bitwarden or KeePass CSV format from headers".to_owned(),
    ))
}

fn get_col<'a>(headers: &[String], record: &'a csv::StringRecord, names: &[&str]) -> &'a str {
    for name in names {
        if let Some(idx) = headers.iter().position(|h| h == name) {
            if let Some(val) = record.get(idx) {
                return val.trim();
            }
        }
    }
    ""
}

fn non_empty(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

fn parse_bitwarden_row(
    headers: &[String],
    record: &csv::StringRecord,
) -> Result<Option<VaultEntry>, VaultError> {
    let entry_type = get_col(headers, record, &["type"]);
    if !entry_type.is_empty() && !entry_type.eq_ignore_ascii_case("login") {
        return Ok(None);
    }
    let title = get_col(headers, record, &["name"]);
    if title.is_empty() {
        return Ok(None);
    }
    let username = get_col(headers, record, &["login_username"]);
    let password = get_col(headers, record, &["login_password"]);
    let url = non_empty(get_col(headers, record, &["login_uri"]));
    let notes = non_empty(get_col(headers, record, &["notes"]));
    let totp = non_empty(get_col(headers, record, &["login_totp"]));
    let folder = get_col(headers, record, &["folder"]);
    let favorite = matches!(
        get_col(headers, record, &["favorite"]).to_lowercase().as_str(),
        "1" | "true" | "yes"
    );

    let mut entry = VaultEntry::new(title.to_owned(), username.to_owned(), password.to_owned())?;
    entry.url = url;
    entry.notes = notes;
    entry.totp_secret = totp;
    entry.favorite = favorite;
    if !folder.is_empty() {
        entry.tags.push(folder.to_owned());
    }
    Ok(Some(entry))
}

fn parse_keepass_row(
    headers: &[String],
    record: &csv::StringRecord,
) -> Result<Option<VaultEntry>, VaultError> {
    let title = get_col(headers, record, &["title", "account"]);
    if title.is_empty() {
        return Ok(None);
    }
    let username = get_col(headers, record, &["username", "login name", "user name"]);
    let password = get_col(headers, record, &["password"]);
    let url = non_empty(get_col(headers, record, &["url", "web site"]));
    let notes = non_empty(get_col(headers, record, &["notes", "comments"]));
    let totp = non_empty(get_col(headers, record, &["totp", "otp"]));
    let group = get_col(headers, record, &["group"]);

    let mut entry = VaultEntry::new(title.to_owned(), username.to_owned(), password.to_owned())?;
    entry.url = url;
    entry.notes = notes;
    entry.totp_secret = totp;
    if !group.is_empty() {
        entry.tags.push(group.to_owned());
    }
    Ok(Some(entry))
}
