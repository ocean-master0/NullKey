//! Cross-Manager Safe Importer (`Doc 20`) for Chrome/Edge CSV, Bitwarden JSON,
//! KeePass 2.x XML, and Generic CSV exports.
//!
//! Enforces strict size/row bounds, URL/forbidden-character sanitization, intra-batch duplicate
//! disambiguation, blind-index conflict preview, and post-commit optional source shredding.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use apm_core::db::Database;
use apm_core::notes::list_note_summaries;
use apm_core::passwords::{
    BatchNoteItem, BatchPasswordItem, commit_import_batch_atomic, list_password_summaries,
    validate_website_name,
};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};
use crate::phishing_guard::{RiskSeverity, analyze_domain_or_url};
use crate::shredder::shred_file_securely;
use crate::site_totp::parse_and_normalize_totp_input;

const MAX_IMPORT_BYTES: u64 = 25 * 1024 * 1024; // 25 MiB
const MAX_IMPORT_ITEMS: usize = 25_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormatHint {
    Auto,
    ChromeCsv,
    BitwardenJson,
    KeePassXml,
    GenericCsv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    Skip,
    Rename,
    Overwrite,
}

#[derive(Debug, Clone)]
struct ImportPasswordCandidate {
    website: String,
    username: String,
    password: Zeroizing<String>,
    notes: Zeroizing<String>,
    totp_normalized: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone)]
struct ImportNoteCandidate {
    title: String,
    content: Zeroizing<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedImportRow {
    pub row_number: usize,
    pub reason: String,
}

#[derive(Debug, Clone)]
struct ParsedBatch {
    detected_format: String,
    passwords: Vec<ImportPasswordCandidate>,
    notes: Vec<ImportNoteCandidate>,
    skipped: Vec<SkippedImportRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportSampleItemView {
    pub kind: String,
    pub title: String,
    pub username: String,
    pub has_totp: bool,
    pub conflict: bool,
    pub phishing_risk: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportPreviewReport {
    pub detected_format: String,
    pub total_passwords: usize,
    pub new_passwords: usize,
    pub conflict_passwords: usize,
    pub total_notes: usize,
    pub new_notes: usize,
    pub conflict_notes: usize,
    pub skipped_count: usize,
    pub phishing_warning_count: usize,
    pub phishing_warnings: Vec<String>,
    pub skipped_samples: Vec<SkippedImportRow>,
    pub sample_items: Vec<ImportSampleItemView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportCommitResult {
    pub detected_format: String,
    pub imported_passwords: usize,
    pub updated_passwords: usize,
    pub imported_notes: usize,
    pub updated_notes: usize,
    pub skipped_conflicts: usize,
    pub skipped_invalid: usize,
    pub source_shredded: bool,
}

fn sanitize_site_label(raw_name: &str, raw_url: Option<&str>) -> String {
    let mut candidate = raw_name.trim().to_string();
    if candidate.is_empty()
        && let Some(u) = raw_url
    {
        candidate = u.trim().to_string();
    }

    if let Ok(parsed) = Url::parse(&candidate)
        && let Some(host) = parsed.host_str()
    {
        candidate = host.trim_start_matches("www.").to_string();
    } else if candidate.to_ascii_lowercase().starts_with("http://")
        || candidate.to_ascii_lowercase().starts_with("https://")
    {
        candidate = candidate
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim_start_matches("www.")
            .to_string();
    }

    let cleaned: String = candidate
        .chars()
        .map(|c| match c {
            '<' | '>' | '"' | '\'' => ' ',
            '&' => '+',
            _ => c,
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "Imported Account".to_string()
    } else {
        collapsed.chars().take(120).collect()
    }
}

fn detect_format(path: &Path, content: &str, hint: ImportFormatHint) -> ImportFormatHint {
    if hint != ImportFormatHint::Auto {
        return hint;
    }
    let trimmed = content.trim_start_matches('\u{FEFF}').trim_start();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if trimmed.starts_with('{') || ext == "json" {
        return ImportFormatHint::BitwardenJson;
    }
    if trimmed.starts_with('<') || ext == "xml" {
        return ImportFormatHint::KeePassXml;
    }
    let first_line = trimmed.lines().next().unwrap_or("").to_ascii_lowercase();
    if first_line.contains("url")
        && first_line.contains("username")
        && first_line.contains("password")
    {
        ImportFormatHint::ChromeCsv
    } else {
        ImportFormatHint::GenericCsv
    }
}

fn read_bounded_import_text(path: &Path) -> Result<Zeroizing<String>> {
    let meta = fs::metadata(path).map_err(|e| {
        ServiceError::Export(format!("Cannot read import file {}: {e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(ServiceError::Export(
            "Import path must be a regular file.".into(),
        ));
    }
    if meta.len() > MAX_IMPORT_BYTES {
        return Err(ServiceError::Export(
            "Import file exceeds 25 MiB safety limit.".into(),
        ));
    }
    let mut raw = Zeroizing::new(fs::read_to_string(path).map_err(|e| {
        ServiceError::Export(format!(
            "Failed reading import file as UTF-8 {}: {e}",
            path.display()
        ))
    })?);
    if raw.starts_with('\u{FEFF}') {
        raw.drain(..'\u{FEFF}'.len_utf8());
    }
    Ok(raw)
}

fn parse_csv_batch(content: &str, is_chrome: bool) -> Result<ParsedBatch> {
    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::Headers)
        .from_reader(content.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| ServiceError::Export(format!("Invalid CSV header: {e}")))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let find_col = |names: &[&str]| -> Option<usize> {
        names
            .iter()
            .find_map(|cand| headers.iter().position(|h| h == cand))
    };

    let idx_name = find_col(&["name", "title", "website", "service", "login_name"]);
    let idx_url = find_col(&["url", "login_uri", "uri", "origin", "host"]);
    let idx_user = find_col(&["username", "login_username", "user", "email", "account"]);
    let idx_pwd = find_col(&["password", "login_password", "pass", "secret"]);
    let idx_notes = find_col(&["note", "notes", "extra", "comment"]);
    let idx_totp = find_col(&["totp", "login_totp", "otp", "2fa"]);

    let Some(pwd_col) = idx_pwd else {
        return Err(ServiceError::Export(
            "CSV file does not contain a 'password' column.".into(),
        ));
    };

    let mut passwords = Vec::new();
    let mut skipped = Vec::new();

    for (row_idx, rec_res) in rdr.records().enumerate() {
        let row_num = row_idx + 2;
        if passwords.len() >= MAX_IMPORT_ITEMS {
            skipped.push(SkippedImportRow {
                row_number: row_num,
                reason: "Reached 25,000 item safety cap".into(),
            });
            break;
        }
        let rec = match rec_res {
            Ok(r) => r,
            Err(e) => {
                skipped.push(SkippedImportRow {
                    row_number: row_num,
                    reason: format!("Malformed CSV row: {e}"),
                });
                continue;
            }
        };

        let get_col = |opt: Option<usize>| -> String {
            opt.and_then(|i| rec.get(i))
                .unwrap_or("")
                .trim()
                .to_string()
        };

        let raw_name = get_col(idx_name);
        let raw_url = get_col(idx_url);
        let user = get_col(idx_user);
        let pwd = Zeroizing::new(get_col(Some(pwd_col)));
        let raw_notes = get_col(idx_notes);
        let raw_totp = get_col(idx_totp);

        if pwd.is_empty() {
            skipped.push(SkippedImportRow {
                row_number: row_num,
                reason: "Empty password skipped".into(),
            });
            continue;
        }

        let website = sanitize_site_label(
            if raw_name.is_empty() {
                &raw_url
            } else {
                &raw_name
            },
            (!raw_url.is_empty()).then_some(raw_url.as_str()),
        );
        if validate_website_name(&website).is_err() {
            skipped.push(SkippedImportRow {
                row_number: row_num,
                reason: "Website name rejected by validation".into(),
            });
            continue;
        }

        let mut notes = raw_notes;
        if !raw_url.is_empty() && !notes.contains(&raw_url) {
            if !notes.is_empty() {
                notes.push('\n');
            }
            notes.push_str(&format!("URL: {raw_url}"));
        }

        let totp_normalized = if raw_totp.is_empty() {
            None
        } else {
            parse_and_normalize_totp_input(&raw_totp).ok()
        };

        passwords.push(ImportPasswordCandidate {
            website,
            username: if user.is_empty() {
                "(no username)".to_string()
            } else {
                user
            },
            password: pwd,
            notes: Zeroizing::new(notes),
            totp_normalized,
        });
    }

    Ok(ParsedBatch {
        detected_format: if is_chrome {
            "Chrome / Edge CSV".into()
        } else {
            "Generic CSV".into()
        },
        passwords,
        notes: Vec::new(),
        skipped,
    })
}

fn parse_bitwarden_json(content: &str) -> Result<ParsedBatch> {
    let root: serde_json::Value = serde_json::from_str(content)
        .map_err(|e| ServiceError::Export(format!("Invalid Bitwarden JSON: {e}")))?;
    if root.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
        return Err(ServiceError::Export(
            "Bitwarden encrypted JSON is not supported — export unencrypted JSON from Bitwarden first.".into(),
        ));
    }

    let items = root
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ServiceError::Export("Bitwarden JSON missing 'items' array.".into()))?;

    let mut passwords = Vec::new();
    let mut notes = Vec::new();
    let mut skipped = Vec::new();

    for (idx, item) in items.iter().enumerate() {
        let row_num = idx + 1;
        if passwords.len() + notes.len() >= MAX_IMPORT_ITEMS {
            break;
        }
        let item_type = item.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let note_text = item
            .get("notes")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();

        if item_type == 1 {
            let Some(login) = item.get("login") else {
                skipped.push(SkippedImportRow {
                    row_number: row_num,
                    reason: "Bitwarden login item missing 'login' object".into(),
                });
                continue;
            };
            let user = login
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let pwd = Zeroizing::new(
                login
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if pwd.trim().is_empty() {
                skipped.push(SkippedImportRow {
                    row_number: row_num,
                    reason: "Empty login password skipped".into(),
                });
                continue;
            }
            let first_uri = login
                .get("uris")
                .and_then(|u| u.as_array())
                .and_then(|arr| arr.first())
                .and_then(|obj| obj.get("uri"))
                .and_then(|s| s.as_str());
            let totp_raw = login
                .get("totp")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();

            let website = sanitize_site_label(name, first_uri);
            let mut full_notes = note_text.to_string();
            if let Some(u) = first_uri
                && !u.is_empty()
                && !full_notes.contains(u)
            {
                if !full_notes.is_empty() {
                    full_notes.push('\n');
                }
                full_notes.push_str(&format!("URL: {u}"));
            }

            passwords.push(ImportPasswordCandidate {
                website,
                username: if user.is_empty() {
                    "(no username)".into()
                } else {
                    user.into()
                },
                password: pwd,
                notes: Zeroizing::new(full_notes),
                totp_normalized: (!totp_raw.is_empty())
                    .then(|| parse_and_normalize_totp_input(totp_raw).ok())
                    .flatten(),
            });
        } else if item_type == 2 {
            let title = if name.is_empty() {
                format!("Bitwarden Note #{row_num}")
            } else {
                name.to_string()
            };
            notes.push(ImportNoteCandidate {
                title,
                content: Zeroizing::new(note_text.to_string()),
            });
        }
    }

    Ok(ParsedBatch {
        detected_format: "Bitwarden JSON".into(),
        passwords,
        notes,
        skipped,
    })
}

fn parse_keepass_xml(content: &str) -> Result<ParsedBatch> {
    let mut reader = Reader::from_str(content);
    // Preserve characters & whitespace inside XML <Value> secrets (`BUG-023`).
    reader.config_mut().trim_text(false);

    let mut passwords = Vec::new();
    let mut skipped = Vec::new();
    let mut buf = Vec::new();

    let mut in_entry = false;
    let mut in_history = false;
    let mut current_key = Zeroizing::new(String::new());
    let mut key_buf = Zeroizing::new(String::new());
    let mut val_buf = Zeroizing::new(String::new());
    let mut reading_key = false;
    let mut reading_val = false;
    let mut fields: HashMap<String, Zeroizing<String>> = HashMap::new();
    let mut row_num = 0usize;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => match e.name().as_ref() {
                "History" => in_history = true,
                "Entry" if !in_history => {
                    in_entry = true;
                    fields.clear();
                    current_key.clear();
                    key_buf.clear();
                    val_buf.clear();
                    reading_key = false;
                    reading_val = false;
                    row_num += 1;
                }
                "Key" if in_entry && !in_history => {
                    reading_key = true;
                    key_buf.clear();
                }
                "Value" if in_entry && !in_history => {
                    reading_val = true;
                    val_buf.clear();
                }
                _ => {}
            },
            Ok(Event::Empty(ref e)) => {
                if e.name().as_ref() == "Value"
                    && in_entry
                    && !in_history
                    && !current_key.is_empty()
                {
                    fields.entry(current_key.as_str().to_string()).or_default();
                    current_key.clear();
                }
            }
            Ok(Event::Text(e)) => {
                let raw = e.into_inner();
                let text = quick_xml::escape::unescape(&raw)
                    .map_err(|err| {
                        ServiceError::Export(format!("KeePass XML decode error: {err}"))
                    })?
                    .into_owned();
                if reading_key {
                    key_buf.push_str(&text);
                } else if reading_val {
                    val_buf.push_str(&text);
                }
            }
            Ok(Event::CData(e)) => {
                let text: &str = e.as_ref();
                if reading_key {
                    key_buf.push_str(text);
                } else if reading_val {
                    val_buf.push_str(text);
                }
            }
            Ok(Event::GeneralRef(e)) => {
                let decoded = if let Some(ch) = e.resolve_char_ref().map_err(|err| {
                    ServiceError::Export(format!("KeePass XML char ref decode error: {err}"))
                })? {
                    ch.to_string()
                } else {
                    let entity_name: &str = e.as_ref();
                    quick_xml::escape::resolve_predefined_entity(entity_name)
                        .ok_or_else(|| {
                            ServiceError::Export(format!(
                                "Unsupported XML entity '&{entity_name};' in KeePass import"
                            ))
                        })?
                        .to_string()
                };
                if reading_key {
                    key_buf.push_str(&decoded);
                } else if reading_val {
                    val_buf.push_str(&decoded);
                }
            }
            Ok(Event::End(ref e)) => match e.name().as_ref() {
                "History" => in_history = false,
                "Key" if reading_key => {
                    reading_key = false;
                    *current_key = key_buf.trim().to_string();
                    key_buf.clear();
                }
                "Value" if reading_val => {
                    reading_val = false;
                    if !current_key.is_empty() {
                        fields.insert(
                            current_key.as_str().to_string(),
                            std::mem::replace(&mut val_buf, Zeroizing::new(String::new())),
                        );
                    }
                    val_buf.clear();
                    current_key.clear();
                }
                "Entry" if in_entry && !in_history => {
                    in_entry = false;
                    if passwords.len() >= MAX_IMPORT_ITEMS {
                        continue;
                    }
                    let title = fields
                        .get("Title")
                        .map(|s| s.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let url = fields
                        .get("URL")
                        .map(|s| s.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let user = fields
                        .get("UserName")
                        .map(|s| s.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let pwd = fields
                        .remove("Password")
                        .unwrap_or_else(|| Zeroizing::new(String::new()));
                    let raw_notes = fields
                        .remove("Notes")
                        .unwrap_or_else(|| Zeroizing::new(String::new()));

                    if pwd.trim().is_empty() {
                        skipped.push(SkippedImportRow {
                            row_number: row_num,
                            reason: "KeePass entry without password skipped".into(),
                        });
                        continue;
                    }

                    let website = sanitize_site_label(
                        if title.trim().is_empty() {
                            &url
                        } else {
                            &title
                        },
                        (!url.trim().is_empty()).then_some(url.as_str()),
                    );
                    let mut notes = raw_notes;
                    if !url.trim().is_empty() && !notes.contains(url.trim()) {
                        if !notes.is_empty() {
                            notes.push('\n');
                        }
                        notes.push_str(&format!("URL: {}", url.trim()));
                    }
                    passwords.push(ImportPasswordCandidate {
                        website,
                        username: if user.trim().is_empty() {
                            "(no username)".into()
                        } else {
                            user.trim().into()
                        },
                        password: pwd,
                        notes,
                        totp_normalized: None,
                    });
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ServiceError::Export(format!("Malformed KeePass XML: {e}")));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(ParsedBatch {
        detected_format: "KeePass 2.x XML".into(),
        passwords,
        notes: Vec::new(),
        skipped,
    })
}

fn disambiguate_batch_duplicates(batch: &mut ParsedBatch) {
    let mut seen_sites: HashSet<String> = HashSet::new();
    for entry in &mut batch.passwords {
        let base_key = entry.website.to_ascii_lowercase();
        if seen_sites.insert(base_key) {
            continue;
        }
        let user_clean = sanitize_site_label(&entry.username, None);
        let with_user = format!("{} ({user_clean})", entry.website);
        if seen_sites.insert(with_user.to_ascii_lowercase()) {
            entry.website = with_user;
            continue;
        }
        let mut n = 2usize;
        loop {
            let numbered = format!("{} (#{n})", entry.website);
            if seen_sites.insert(numbered.to_ascii_lowercase()) {
                entry.website = numbered;
                break;
            }
            n += 1;
        }
    }

    let mut seen_notes: HashSet<String> = HashSet::new();
    for note in &mut batch.notes {
        if seen_notes.insert(note.title.to_ascii_lowercase()) {
            continue;
        }
        let mut n = 2usize;
        loop {
            let next = format!("{} (#{n})", note.title);
            if seen_notes.insert(next.to_ascii_lowercase()) {
                note.title = next;
                break;
            }
            n += 1;
        }
    }
}

fn parse_import_batch(path: &Path, hint: ImportFormatHint) -> Result<ParsedBatch> {
    let content = read_bounded_import_text(path)?;
    let fmt = detect_format(path, &content, hint);
    let mut batch = match fmt {
        ImportFormatHint::ChromeCsv => parse_csv_batch(&content, true)?,
        ImportFormatHint::GenericCsv | ImportFormatHint::Auto => parse_csv_batch(&content, false)?,
        ImportFormatHint::BitwardenJson => parse_bitwarden_json(&content)?,
        ImportFormatHint::KeePassXml => parse_keepass_xml(&content)?,
    };
    disambiguate_batch_duplicates(&mut batch);
    Ok(batch)
}

pub fn preview_import(
    db: &Database,
    vault_dek: &[u8; 32],
    file_path: &Path,
    hint: ImportFormatHint,
) -> Result<ImportPreviewReport> {
    let batch = parse_import_batch(file_path, hint)?;
    let existing_sites: HashSet<String> = list_password_summaries(db, vault_dek)?
        .into_iter()
        .map(|s| s.website.to_ascii_lowercase())
        .collect();
    let existing_notes: HashSet<String> = list_note_summaries(db, vault_dek)?
        .into_iter()
        .map(|s| s.title.to_ascii_lowercase())
        .collect();

    let existing_site_vec: Vec<String> = existing_sites.iter().cloned().collect();
    let mut new_passwords = 0usize;
    let mut conflict_passwords = 0usize;
    let mut phishing_warning_count = 0usize;
    let mut phishing_warnings = Vec::new();
    let mut sample_items = Vec::new();

    for p in &batch.passwords {
        let conflict = existing_sites.contains(&p.website.to_ascii_lowercase());
        if conflict {
            conflict_passwords += 1;
        } else {
            new_passwords += 1;
        }
        let url_line = p
            .notes
            .lines()
            .find_map(|l| l.strip_prefix("URL: "))
            .unwrap_or(&p.website);
        let risk = analyze_domain_or_url(url_line, &existing_site_vec);
        let phishing_risk = if risk.overall_severity >= RiskSeverity::Warning {
            phishing_warning_count += 1;
            let first_msg = risk
                .findings
                .first()
                .map(|f| f.message.clone())
                .unwrap_or_else(|| format!("Suspicious domain '{}'", p.website));
            if phishing_warnings.len() < 10 {
                phishing_warnings.push(format!("{}: {}", p.website, first_msg));
            }
            Some(first_msg)
        } else {
            None
        };
        if sample_items.len() < 12 {
            sample_items.push(ImportSampleItemView {
                kind: "login".into(),
                title: p.website.clone(),
                username: p.username.clone(),
                has_totp: p.totp_normalized.is_some(),
                conflict,
                phishing_risk,
            });
        }
    }

    let mut new_notes = 0usize;
    let mut conflict_notes = 0usize;
    for n in &batch.notes {
        let conflict = existing_notes.contains(&n.title.to_ascii_lowercase());
        if conflict {
            conflict_notes += 1;
        } else {
            new_notes += 1;
        }
        if sample_items.len() < 12 {
            sample_items.push(ImportSampleItemView {
                kind: "note".into(),
                title: n.title.clone(),
                username: String::new(),
                has_totp: false,
                conflict,
                phishing_risk: None,
            });
        }
    }

    Ok(ImportPreviewReport {
        detected_format: batch.detected_format,
        total_passwords: batch.passwords.len(),
        new_passwords,
        conflict_passwords,
        total_notes: batch.notes.len(),
        new_notes,
        conflict_notes,
        skipped_count: batch.skipped.len(),
        phishing_warning_count,
        phishing_warnings,
        skipped_samples: batch.skipped.into_iter().take(10).collect(),
        sample_items,
    })
}

pub fn commit_import(
    db: &Database,
    vault_dek: &[u8; 32],
    file_path: &Path,
    hint: ImportFormatHint,
    policy: ConflictPolicy,
    shred_source: bool,
) -> Result<ImportCommitResult> {
    let batch = parse_import_batch(file_path, hint)?;
    let mut existing_sites: HashSet<String> = list_password_summaries(db, vault_dek)?
        .into_iter()
        .map(|s| s.website.to_ascii_lowercase())
        .collect();
    let mut existing_notes: HashSet<String> = list_note_summaries(db, vault_dek)?
        .into_iter()
        .map(|s| s.title.to_ascii_lowercase())
        .collect();

    let mut skipped_conflicts = 0usize;
    struct PreparedPassword {
        website: String,
        username: String,
        password: Zeroizing<String>,
        notes: Zeroizing<String>,
        overwrite: bool,
        totp_normalized: Option<Zeroizing<String>>,
    }
    struct PreparedNote {
        title: String,
        content: Zeroizing<String>,
        overwrite: bool,
    }

    let mut prepared_passwords = Vec::with_capacity(batch.passwords.len());
    for p in &batch.passwords {
        let conflict = existing_sites.contains(&p.website.to_ascii_lowercase());
        let (target_site, overwrite) = match (conflict, policy) {
            (false, _) => (p.website.clone(), false),
            (true, ConflictPolicy::Skip) => {
                skipped_conflicts += 1;
                continue;
            }
            (true, ConflictPolicy::Overwrite) => (p.website.clone(), true),
            (true, ConflictPolicy::Rename) => {
                let mut n = 2usize;
                loop {
                    let renamed = format!("{} (Imported #{n})", p.website);
                    if !existing_sites.contains(&renamed.to_ascii_lowercase()) {
                        break (renamed, false);
                    }
                    n += 1;
                }
            }
        };
        existing_sites.insert(target_site.to_ascii_lowercase());
        prepared_passwords.push(PreparedPassword {
            website: target_site,
            username: p.username.clone(),
            password: p.password.clone(),
            notes: p.notes.clone(),
            overwrite,
            totp_normalized: p.totp_normalized.clone(),
        });
    }

    let mut prepared_notes = Vec::with_capacity(batch.notes.len());
    for n in &batch.notes {
        let conflict = existing_notes.contains(&n.title.to_ascii_lowercase());
        let (target_title, overwrite) = match (conflict, policy) {
            (false, _) => (n.title.clone(), false),
            (true, ConflictPolicy::Skip) => {
                skipped_conflicts += 1;
                continue;
            }
            (true, ConflictPolicy::Overwrite) => (n.title.clone(), true),
            (true, ConflictPolicy::Rename) => {
                let mut idx = 2usize;
                loop {
                    let renamed = format!("{} (Imported #{idx})", n.title);
                    if !existing_notes.contains(&renamed.to_ascii_lowercase()) {
                        break (renamed, false);
                    }
                    idx += 1;
                }
            }
        };
        existing_notes.insert(target_title.to_ascii_lowercase());
        prepared_notes.push(PreparedNote {
            title: target_title,
            content: n.content.clone(),
            overwrite,
        });
    }

    let pw_refs: Vec<BatchPasswordItem<'_>> = prepared_passwords
        .iter()
        .map(|p| BatchPasswordItem {
            website: &p.website,
            username: &p.username,
            password: &p.password,
            notes: &p.notes,
            overwrite: p.overwrite,
            totp_normalized: p.totp_normalized.as_ref().map(|s| s.as_str()),
        })
        .collect();
    let note_refs: Vec<BatchNoteItem<'_>> = prepared_notes
        .iter()
        .map(|n| BatchNoteItem {
            title: &n.title,
            content: &n.content,
            overwrite: n.overwrite,
        })
        .collect();

    let (imported_passwords, updated_passwords, imported_notes, updated_notes) =
        commit_import_batch_atomic(db, vault_dek, &pw_refs, &note_refs)?;

    let source_shredded = if shred_source {
        match shred_file_securely(file_path) {
            Ok(()) => true,
            Err(err) => {
                // DB commit already succeeded; never falsely abort the whole import (`BUG-057`).
                tracing::warn!(error = %err, "Import committed, but source file shredding failed");
                false
            }
        }
    } else {
        false
    };

    Ok(ImportCommitResult {
        detected_format: batch.detected_format,
        imported_passwords,
        updated_passwords,
        imported_notes,
        updated_notes,
        skipped_conflicts,
        skipped_invalid: batch.skipped.len(),
        source_shredded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use apm_core::passwords::get_decrypted_password;
    use tempfile::TempDir;

    #[test]
    fn chrome_csv_with_bom_query_amp_and_duplicate_domain_imports_and_shreds() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("vault.db")).unwrap();
        let dek = [21u8; 32];

        let csv_path = dir.path().join("passwords.csv");
        let body = "\u{FEFF}name,url,username,password,note\n\
            Google,https://accounts.google.com/signin?a=1&b=2,alice@gmail.com,Secret!Alice99,Primary\n\
            Google,https://accounts.google.com/signin,bob@gmail.com,Secret!Bob99,\n\
            EmptyRow,https://empty.test,nobody,,ignored\n";
        fs::write(&csv_path, body).unwrap();

        let prev = preview_import(&db, &dek, &csv_path, ImportFormatHint::Auto).unwrap();
        assert_eq!(prev.detected_format, "Chrome / Edge CSV");
        assert_eq!(prev.total_passwords, 2);
        assert_eq!(prev.new_passwords, 2);
        assert_eq!(prev.skipped_count, 1);

        let res = commit_import(
            &db,
            &dek,
            &csv_path,
            ImportFormatHint::Auto,
            ConflictPolicy::Skip,
            true,
        )
        .unwrap();
        assert_eq!(res.imported_passwords, 2);
        assert!(res.source_shredded);
        assert!(!csv_path.exists());

        let summaries = list_password_summaries(&db, &dek).unwrap();
        assert_eq!(summaries.len(), 2);
    }

    #[test]
    fn bitwarden_json_and_keepass_xml_import_cleanly() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("vault.db")).unwrap();
        let dek = [22u8; 32];

        let bw_path = dir.path().join("bw.json");
        let bw_json = r#"{
          "encrypted": false,
          "items": [
            {
              "type": 1,
              "name": "GitHub",
              "notes": "work",
              "login": {
                "username": "octocat",
                "password": "Gh!Password2026",
                "totp": "JBSWY3DPEHPK3PXP",
                "uris": [{"uri": "https://github.com/login"}]
              }
            },
            {
              "type": 2,
              "name": "API Keys",
              "notes": "TOKEN=xyz"
            }
          ]
        }"#;
        fs::write(&bw_path, bw_json).unwrap();
        let res_bw = commit_import(
            &db,
            &dek,
            &bw_path,
            ImportFormatHint::Auto,
            ConflictPolicy::Skip,
            false,
        )
        .unwrap();
        assert_eq!(res_bw.imported_passwords, 1);
        assert_eq!(res_bw.imported_notes, 1);

        let summaries = list_password_summaries(&db, &dek).unwrap();
        let dec = get_decrypted_password(&db, &dek, summaries[0].id).unwrap();
        assert!(dec.has_totp);

        let kp_path = dir.path().join("kp.xml");
        let kp_xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <KeePassFile><Root><Group>
          <Entry>
            <String><Key>Title</Key><Value>Proton</Value></String>
            <String><Key>URL</Key><Value>https://proton.me</Value></String>
            <String><Key>UserName</Key><Value>me@pm.me</Value></String>
            <String><Key>Password</Key><Value>Proton!Strong77</Value></String>
            <History><Entry><String><Key>Title</Key><Value>Old</Value></String></Entry></History>
          </Entry>
        </Group></Root></KeePassFile>"#;
        fs::write(&kp_path, kp_xml).unwrap();
        let res_kp = commit_import(
            &db,
            &dek,
            &kp_path,
            ImportFormatHint::Auto,
            ConflictPolicy::Rename,
            false,
        )
        .unwrap();
        assert_eq!(res_kp.imported_passwords, 1);
    }

    #[test]
    fn keepass_xml_entities_cdata_whitespace_and_atomic_rollback() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("atomic.db")).unwrap();
        let dek = [42u8; 32];

        // KeePass XML with entities (&amp;, &lt;, &gt;), CDATA notes, leading/trailing spaces,
        // and a whitespace-only entry that must be skipped.
        let kp_path = dir.path().join("kp_entities.xml");
        let kp_xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <KeePassFile><Root><Group>
          <Entry>
            <String><Key>Title</Key><Value>CustomApp</Value></String>
            <String><Key>URL</Key><Value>https://app.example</Value></String>
            <String><Key>UserName</Key><Value>u@app.example</Value></String>
            <String><Key>Password</Key><Value>  P@ss&amp;123 &lt;x&gt; </Value></String>
            <String><Key>Notes</Key><Value><![CDATA[sec&ret line]]></Value></String>
          </Entry>
          <Entry>
            <String><Key>Title</Key><Value>BlankPwd</Value></String>
            <String><Key>URL</Key><Value>https://blank.example</Value></String>
            <String><Key>UserName</Key><Value>nobody</Value></String>
            <String><Key>Password</Key><Value>   </Value></String>
          </Entry>
        </Group></Root></KeePassFile>"#;
        fs::write(&kp_path, kp_xml).unwrap();

        let res = commit_import(
            &db,
            &dek,
            &kp_path,
            ImportFormatHint::KeePassXml,
            ConflictPolicy::Skip,
            false,
        )
        .unwrap();
        assert_eq!(res.imported_passwords, 1);
        assert_eq!(res.skipped_invalid, 1);

        let list = list_password_summaries(&db, &dek).unwrap();
        assert_eq!(list.len(), 1);
        let entry = get_decrypted_password(&db, &dek, list[0].id).unwrap();
        assert_eq!(&*entry.password, "  P@ss&123 <x> ");
        assert_eq!(&*entry.notes, "sec&ret line\nURL: https://app.example");

        // Atomic batch rollback: if note commit fails after 1st password, 1st must NOT be committed.
        let good_pw = [BatchPasswordItem {
            website: "atomic-rollback.example",
            username: "a@example.com",
            password: "ValidPassword!123",
            notes: "",
            overwrite: false,
            totp_normalized: None,
        }];
        let bad_note = [BatchNoteItem {
            title: "",
            content: "triggers invalid empty title after password insert",
            overwrite: false,
        }];
        assert!(commit_import_batch_atomic(&db, &dek, &good_pw, &bad_note).is_err());
        let after = list_password_summaries(&db, &dek).unwrap();
        assert!(
            !after.iter().any(|s| s.website == "atomic-rollback.example"),
            "first entry leaked despite batch rollback"
        );
    }
}
