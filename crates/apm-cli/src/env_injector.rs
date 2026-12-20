//! CLI `.env` Secret Injector (`Spec 29 Part A`: `apm-cli run`).
//!
//! Resolves `nk://<kind>/<target>/<field>` references directly from NullKey's encrypted
//! SQLite vault into spawned child-process RAM environment variables without ever writing
//! decrypted `.env` files to disk or calling `std::env::set_var`.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use apm_core::auth::VaultSession;
use apm_core::cards::{get_decrypted_card, list_card_summaries};
use apm_core::config::{AppConfig, PathConfig};
use apm_core::custom_fields::{CustomFieldType, ParentKind, get_custom_field_by_label};
use apm_core::identities::{get_decrypted_identity, list_identity_summaries};
use apm_core::notes::{get_decrypted_note, list_note_summaries};
use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use apm_services::site_totp::generate_current_otp;
use zeroize::Zeroizing;

type DynError = Box<dyn std::error::Error>;

fn default_nullkey_root_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return Some(PathBuf::from(appdata).join("NullKey"));
    }
    #[cfg(not(windows))]
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return Some(PathBuf::from(xdg).join("NullKey"));
    } else if let Some(home) = std::env::var_os("HOME") {
        return Some(PathBuf::from(home).join(".local/share/NullKey"));
    }
    None
}

/// Resolve the vault SQLite database path from `--db`, `--profile`, `./data/passwords.db`,
/// or NullKey's `profiles.json` registry.
pub fn resolve_run_db_path(
    db: Option<PathBuf>,
    profile: Option<&str>,
) -> Result<PathBuf, DynError> {
    if let Some(explicit) = db {
        if !explicit.is_file() {
            return Err(format!("vault database does not exist: {}", explicit.display()).into());
        }
        return Ok(explicit);
    }

    if let Some(query) = profile {
        let root = default_nullkey_root_dir()
            .ok_or("cannot locate user AppData directory for --profile lookup")?;
        let reg_path = root.join("profiles.json");
        if !reg_path.is_file() {
            return Err(format!(
                "NullKey profiles registry not found at {} (pass --db explicitly)",
                reg_path.display()
            )
            .into());
        }
        let raw = std::fs::read_to_string(&reg_path)?;
        let reg: serde_json::Value = serde_json::from_str(&raw)?;
        let trimmed = query.trim();
        let entry_val = reg["entries"]
            .as_array()
            .and_then(|arr| {
                arr.iter().find(|e| {
                    e["id"].as_str() == Some(trimmed)
                        || e["name"]
                            .as_str()
                            .is_some_and(|n| n.eq_ignore_ascii_case(trimmed))
                })
            })
            .ok_or_else(|| format!("profile '{trimmed}' not found in {}", reg_path.display()))?;
        let base_dir = entry_val["base_dir"]
            .as_str()
            .map(PathBuf::from)
            .ok_or("invalid profile entry base_dir")?;
        let name = entry_val["name"].as_str().unwrap_or(trimmed);
        let db_path = PathConfig::from_base(&base_dir).db_path();
        if !db_path.is_file() {
            return Err(format!(
                "vault database for profile '{name}' missing: {}",
                db_path.display()
            )
            .into());
        }
        return Ok(db_path);
    }

    let local_default = PathBuf::from("data/passwords.db");
    if local_default.is_file() {
        return Ok(local_default);
    }

    if let Some(root) = default_nullkey_root_dir() {
        let reg_path = root.join("profiles.json");
        if reg_path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&reg_path)
            && let Ok(reg) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(active_id) = reg["active_profile_id"].as_str()
            && let Some(active_dir) = reg["entries"].as_array().and_then(|arr| {
                arr.iter()
                    .find(|e| e["id"].as_str() == Some(active_id))
                    .and_then(|e| e["base_dir"].as_str())
            })
        {
            let db_path = PathConfig::from_base(active_dir).db_path();
            if db_path.is_file() {
                return Ok(db_path);
            }
        }
        let default_app_db = root.join("data").join("passwords.db");
        if default_app_db.is_file() {
            return Ok(default_app_db);
        }
    }

    Err(format!(
        "vault database does not exist: {} (pass --db <path> or --profile <name>)",
        local_default.display()
    )
    .into())
}

/// Parse explicit `--env-file` inputs (or optional `./.env` when none given), returning raw
/// key-value templates without mutating the current process environment.
pub fn collect_env_templates(env_files: &[PathBuf]) -> Result<BTreeMap<String, String>, DynError> {
    let mut vars = BTreeMap::new();

    if env_files.is_empty() {
        let default_env = Path::new(".env");
        if default_env.is_file() {
            load_single_dotenv(default_env, &mut vars)?;
        }
    } else {
        for path in env_files {
            if !path.is_file() {
                return Err(format!("env file does not exist: {}", path.display()).into());
            }
            load_single_dotenv(path, &mut vars)?;
        }
    }

    // Include any caller environment variables that explicitly contain `nk://` references.
    for (k, v) in std::env::vars() {
        if v.contains("nk://") && !vars.contains_key(&k) {
            vars.insert(k, v);
        }
    }

    Ok(vars)
}

fn load_single_dotenv(path: &Path, out: &mut BTreeMap<String, String>) -> Result<(), DynError> {
    let iter = dotenvy::from_path_iter(path)
        .map_err(|e| format!("failed reading env file {}: {e}", path.display()))?;
    for item in iter {
        let (k, v) =
            item.map_err(|e| format!("invalid syntax in env file {}: {e}", path.display()))?;
        out.insert(k, v);
    }
    Ok(())
}

pub fn templates_need_vault(templates: &BTreeMap<String, String>) -> bool {
    templates.values().any(|v| v.contains("nk://"))
}

struct ResolverContext<'a> {
    session: &'a VaultSession,
    pwd_summaries: Vec<apm_core::passwords::PasswordSummary>,
    note_summaries: Vec<apm_core::notes::NoteSummary>,
    card_summaries: Vec<apm_core::cards::CardSummary>,
    identity_summaries: Vec<apm_core::identities::IdentitySummary>,
    pwd_cache: HashMap<i64, apm_core::passwords::DecryptedPasswordEntry>,
    note_cache: HashMap<i64, apm_core::notes::DecryptedNote>,
    card_cache: HashMap<String, apm_core::cards::DecryptedCard>,
    identity_cache: HashMap<String, apm_core::identities::DecryptedIdentity>,
}

pub type ResolvedEnvPlan = (HashMap<String, Zeroizing<String>>, Vec<Zeroizing<String>>);

/// Resolve every `nk://<kind>/<target>/<field>` occurrence inside all template values.
/// Returns `(resolved_env_map, sensitive_values_for_redaction)`.
pub fn resolve_env_templates(
    session: &VaultSession,
    templates: &BTreeMap<String, String>,
) -> Result<ResolvedEnvPlan, DynError> {
    if session.is_duress {
        // Keep Duress vaults indistinguishable in CLI output (`BUG-019`).
        return Err("Vault unlock or secret resolution failed".into());
    }

    let mut ctx = ResolverContext {
        session,
        pwd_summaries: list_password_summaries(&session.db, session.dek())?,
        note_summaries: list_note_summaries(&session.db, session.dek())?,
        card_summaries: list_card_summaries(&session.db, session.dek())?,
        identity_summaries: list_identity_summaries(&session.db, session.dek())?,
        pwd_cache: HashMap::new(),
        note_cache: HashMap::new(),
        card_cache: HashMap::new(),
        identity_cache: HashMap::new(),
    };

    let mut resolved = HashMap::with_capacity(templates.len());
    let mut secrets: Vec<Zeroizing<String>> = Vec::new();

    for (env_key, raw_template) in templates {
        if !raw_template.contains("nk://") {
            resolved.insert(env_key.clone(), Zeroizing::new(raw_template.clone()));
            continue;
        }
        let expanded = expand_nk_template(&mut ctx, raw_template, &mut secrets)?;
        resolved.insert(env_key.clone(), expanded);
    }

    Ok((resolved, secrets))
}

fn expand_nk_template(
    ctx: &mut ResolverContext<'_>,
    template: &str,
    secrets_out: &mut Vec<Zeroizing<String>>,
) -> Result<Zeroizing<String>, DynError> {
    let mut out = Zeroizing::new(String::with_capacity(template.len()));
    let mut cursor = 0usize;

    while let Some(rel_idx) = template[cursor..].find("nk://") {
        let start = cursor + rel_idx;
        out.push_str(&template[cursor..start]);

        let token_start = start + "nk://".len();
        let token_end = find_nk_token_end(&template[token_start..]) + token_start;
        let ref_spec = &template[token_start..token_end];
        if ref_spec.is_empty() {
            return Err("empty nk:// secret reference in environment template".into());
        }

        let secret_val = resolve_single_nk_ref(ctx, ref_spec)?;
        if secret_val.len() >= 4 {
            secrets_out.push(secret_val.clone());
        }
        out.push_str(&secret_val);
        cursor = token_end;
    }

    out.push_str(&template[cursor..]);
    Ok(out)
}

fn find_nk_token_end(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    for (idx, ch) in rest.char_indices() {
        if ch == '#' && idx > 0 && bytes[idx - 1] == b'/' {
            continue;
        }
        if ch == '?' && rest[idx..].to_ascii_lowercase().starts_with("?totp=live") {
            return idx + "?totp=live".len();
        }
        if ch.is_ascii_whitespace()
            || matches!(
                ch,
                '@' | '?' | '&' | '#' | '\'' | '"' | ',' | ';' | ')' | ']' | '>' | '<' | '{' | '}'
            )
        {
            return idx;
        }
    }
    rest.len()
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn resolve_single_nk_ref(
    ctx: &mut ResolverContext<'_>,
    spec: &str,
) -> Result<Zeroizing<String>, DynError> {
    let (spec_base, query_opt) = match spec.split_once('?') {
        Some((b, q)) => (b, Some(q.trim().to_ascii_lowercase())),
        None => (spec, None),
    };
    let Some((kind_raw, rest)) = spec_base.split_once('/') else {
        return Err(format!(
            "invalid nk:// reference 'nk://{spec}' (expected nk://<kind>/<target>[/<field>])"
        )
        .into());
    };
    let kind = kind_raw.trim().to_ascii_lowercase();

    if kind == "custom" {
        let parts: Vec<&str> = rest.splitn(3, '/').collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid custom field reference 'nk://{spec}' (expected nk://custom/<parent_kind>/<target>/<label>)"
            )
            .into());
        }
        let parent_kind = ParentKind::parse(parts[0])?;
        let target = percent_decode_simple(parts[1].trim());
        let label = percent_decode_simple(parts[2].trim());
        let parent_id = match parent_kind {
            ParentKind::Password => {
                find_unique_password_id(&target, &ctx.pwd_summaries)?.to_string()
            }
            ParentKind::Note => find_unique_note_id(&target, &ctx.note_summaries)?.to_string(),
            ParentKind::Card => find_unique_card_id(&target, &ctx.card_summaries)?,
            ParentKind::Identity => find_unique_identity_id(&target, &ctx.identity_summaries)?,
        };
        let cf = get_custom_field_by_label(
            &ctx.session.db,
            ctx.session.dek(),
            parent_kind,
            &parent_id,
            &label,
        )?
        .ok_or_else(|| {
            format!(
                "custom field '{label}' not found on {} '{target}'",
                parent_kind.as_str()
            )
        })?;
        return match cf.field_type {
            CustomFieldType::Totp => {
                let live = generate_current_otp(&cf.value)?;
                Ok(Zeroizing::new(live.code))
            }
            _ => Ok(cf.value),
        };
    }

    let (target_raw, field_opt) = match rest.rsplit_once('/') {
        Some((t, f)) => (t, Some(f)),
        None => (rest, None),
    };
    let target = percent_decode_simple(target_raw.trim());
    let field = if query_opt.as_deref() == Some("totp=live") {
        "totp".to_string()
    } else {
        field_opt
            .map(|f| f.trim().to_ascii_lowercase())
            .unwrap_or_else(|| match kind.as_str() {
                "notes" | "note" => "content".to_string(),
                "cards" | "card" => "number".to_string(),
                _ => "password".to_string(),
            })
    };

    if target.is_empty() || field.is_empty() {
        return Err(format!("invalid nk:// reference 'nk://{spec}': empty target or field").into());
    }

    match kind.as_str() {
        "passwords" | "password" => {
            let entry_id = find_unique_password_id(&target, &ctx.pwd_summaries)?;
            if !ctx.pwd_cache.contains_key(&entry_id) {
                let decrypted =
                    get_decrypted_password(&ctx.session.db, ctx.session.dek(), entry_id)?;
                ctx.pwd_cache.insert(entry_id, decrypted);
            }
            let entry = &ctx.pwd_cache[&entry_id];
            match field.as_str() {
                "password" => Ok(entry.password.clone()),
                "username" => Ok(Zeroizing::new(entry.username.clone())),
                "notes" => Ok(entry.notes.clone()),
                "website" => Ok(Zeroizing::new(entry.website.clone())),
                "totp" => {
                    let totp_cfg = entry.totp_config.as_ref().ok_or_else(|| {
                        format!(
                            "password entry '{}' does not have a TOTP secret configured",
                            entry.website
                        )
                    })?;
                    let live = generate_current_otp(totp_cfg)?;
                    Ok(Zeroizing::new(live.code))
                }
                other => Err(format!(
                    "unknown password field '{other}' in 'nk://{spec}' (supported: password, username, notes, website, totp)"
                )
                .into()),
            }
        }
        "notes" | "note" => {
            let note_id = find_unique_note_id(&target, &ctx.note_summaries)?;
            if !ctx.note_cache.contains_key(&note_id) {
                let decrypted = get_decrypted_note(&ctx.session.db, ctx.session.dek(), note_id)?;
                ctx.note_cache.insert(note_id, decrypted);
            }
            let note = &ctx.note_cache[&note_id];
            match field.as_str() {
                "content" | "body" => Ok(note.content.clone()),
                "title" => Ok(Zeroizing::new(note.title.clone())),
                other => Err(format!(
                    "unknown note field '{other}' in 'nk://{spec}' (supported: content, title)"
                )
                .into()),
            }
        }
        "cards" | "card" => {
            let card_id = find_unique_card_id(&target, &ctx.card_summaries)?;
            if !ctx.card_cache.contains_key(&card_id) {
                let decrypted =
                    get_decrypted_card(&ctx.session.db, ctx.session.dek(), &card_id)?;
                ctx.card_cache.insert(card_id.clone(), decrypted);
            }
            let card = &ctx.card_cache[&card_id];
            match field.as_str() {
                "number" => Ok(card.number.clone()),
                "cvv" => Ok(card.cvv.clone()),
                "pin" => Ok(card.pin.clone()),
                "exp" | "expiry" => Ok(Zeroizing::new(format!("{}/{}", card.exp_month, card.exp_year))),
                "cardholder" => Ok(Zeroizing::new(card.cardholder.clone())),
                "brand" => Ok(Zeroizing::new(card.brand.clone())),
                "notes" => Ok(card.notes.clone()),
                other => Err(format!(
                    "unknown card field '{other}' in 'nk://{spec}' (supported: number, cvv, pin, exp, cardholder, brand, notes)"
                )
                .into()),
            }
        }
        "identities" | "identity" => {
            let ident_id = find_unique_identity_id(&target, &ctx.identity_summaries)?;
            if !ctx.identity_cache.contains_key(&ident_id) {
                let decrypted =
                    get_decrypted_identity(&ctx.session.db, ctx.session.dek(), &ident_id)?;
                ctx.identity_cache.insert(ident_id.clone(), decrypted);
            }
            let ident = &ctx.identity_cache[&ident_id];
            let val = ident.payload.get_field(&field).ok_or_else(|| {
                format!(
                    "field '{field}' not present on identity '{}' in 'nk://{spec}'",
                    ident.title
                )
            })?;
            Ok(Zeroizing::new(val.to_string()))
        }
        other => Err(format!(
            "unsupported vault item kind '{other}' in 'nk://{spec}' (supported: passwords, notes, cards, identities, custom)"
        )
        .into()),
    }
}

fn find_unique_password_id(
    target: &str,
    summaries: &[apm_core::passwords::PasswordSummary],
) -> Result<i64, DynError> {
    if let Some(id_str) = target.strip_prefix('#')
        && let Ok(parsed_id) = id_str.parse::<i64>()
        && summaries.iter().any(|s| s.id == parsed_id)
    {
        return Ok(parsed_id);
    }
    let matches: Vec<i64> = summaries
        .iter()
        .filter(|s| s.website.eq_ignore_ascii_case(target))
        .map(|s| s.id)
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!("vault password entry '{target}' not found").into()),
        n => Err(format!("ambiguous vault password target '{target}' matched {n} entries").into()),
    }
}

fn find_unique_note_id(
    target: &str,
    summaries: &[apm_core::notes::NoteSummary],
) -> Result<i64, DynError> {
    if let Some(id_str) = target.strip_prefix('#')
        && let Ok(parsed_id) = id_str.parse::<i64>()
        && summaries.iter().any(|s| s.id == parsed_id)
    {
        return Ok(parsed_id);
    }
    let matches: Vec<i64> = summaries
        .iter()
        .filter(|s| s.title.eq_ignore_ascii_case(target))
        .map(|s| s.id)
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!("vault secure note '{target}' not found").into()),
        n => Err(format!("ambiguous vault note target '{target}' matched {n} entries").into()),
    }
}

fn find_unique_card_id(
    target: &str,
    summaries: &[apm_core::cards::CardSummary],
) -> Result<String, DynError> {
    let raw_id = target.strip_prefix('#').unwrap_or(target);
    if let Some(exact) = summaries.iter().find(|s| s.id == raw_id) {
        return Ok(exact.id.clone());
    }
    let matches: Vec<String> = summaries
        .iter()
        .filter(|s| s.title.eq_ignore_ascii_case(target))
        .map(|s| s.id.clone())
        .collect();
    match matches.len() {
        1 => Ok(matches[0].clone()),
        0 => Err(format!("vault card '{target}' not found").into()),
        n => Err(format!("ambiguous vault card target '{target}' matched {n} entries").into()),
    }
}

fn find_unique_identity_id(
    target: &str,
    summaries: &[apm_core::identities::IdentitySummary],
) -> Result<String, DynError> {
    let raw_id = target.strip_prefix('#').unwrap_or(target);
    if let Some(exact) = summaries.iter().find(|s| s.id == raw_id) {
        return Ok(exact.id.clone());
    }
    let matches: Vec<String> = summaries
        .iter()
        .filter(|s| s.title.eq_ignore_ascii_case(target))
        .map(|s| s.id.clone())
        .collect();
    match matches.len() {
        1 => Ok(matches[0].clone()),
        0 => Err(format!("vault identity '{target}' not found").into()),
        n => Err(format!("ambiguous vault identity target '{target}' matched {n} entries").into()),
    }
}

fn redact_line(mut line: String, sorted_secrets: &[Zeroizing<String>]) -> String {
    for secret in sorted_secrets {
        let s = secret.as_str();
        if s.len() >= 4 && line.contains(s) {
            line = line.replace(s, "[NK_REDACTED]");
        }
    }
    line
}

fn expand_redaction_secrets(secrets: &[Zeroizing<String>]) -> Vec<Zeroizing<String>> {
    // Also index individual non-trivial lines of multi-line secrets so line-buffered pipe masking
    // catches PEM keys / multi-line notes even with CRLF vs LF differences (`BUG-018`).
    let mut expanded: Vec<Zeroizing<String>> = Vec::with_capacity(secrets.len());
    for s in secrets {
        let raw = s.as_str();
        if raw.len() >= 4 {
            expanded.push(Zeroizing::new(raw.to_string()));
        }
        if raw.contains('\n') || raw.contains('\r') {
            for part in raw.split(['\n', '\r']) {
                let trimmed = part.trim();
                if trimmed.len() >= 4 {
                    expanded.push(Zeroizing::new(trimmed.to_string()));
                }
            }
        }
    }
    expanded.sort_by_key(|v| std::cmp::Reverse(v.len()));
    expanded.dedup_by(|a, b| a.as_str() == b.as_str());
    expanded
}

fn stream_redacted_pipe<R: io::Read + Send + 'static, W: io::Write + Send + 'static>(
    reader: R,
    mut writer: W,
    secrets: Vec<Zeroizing<String>>,
) -> std::thread::JoinHandle<()> {
    let expanded = expand_redaction_secrets(&secrets);
    std::thread::spawn(move || {
        let mut br = BufReader::new(reader);
        let mut buf = Vec::with_capacity(512);
        loop {
            buf.clear();
            match br.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Err(_) => {
                    if !buf.is_empty() {
                        let line = String::from_utf8_lossy(&buf).into_owned();
                        let cleaned = redact_line(line, &expanded);
                        let _ = writer.write_all(cleaned.as_bytes());
                        let _ = writer.flush();
                    }
                    break;
                }
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).into_owned();
                    let cleaned = redact_line(line, &expanded);
                    let _ = writer.write_all(cleaned.as_bytes());
                    let _ = writer.flush();
                }
            }
        }
    })
}

/// Execute the child process with resolved secrets injected exclusively into its RAM environment.
pub fn spawn_child_with_injected_env(
    command: &[String],
    mut resolved_env: HashMap<String, Zeroizing<String>>,
    mut secrets_for_mask: Vec<Zeroizing<String>>,
    no_mask_output: bool,
) -> Result<i32, DynError> {
    let (program, args) = command
        .split_first()
        .ok_or("no command provided after `apm-cli run --`")?;

    let mut cmd = Command::new(program);
    cmd.args(args);
    for (k, v) in &resolved_env {
        cmd.env(k, v.as_str());
    }

    if no_mask_output || secrets_for_mask.is_empty() {
        // Explicit clear after setting child env strings.
        resolved_env.clear();
        secrets_for_mask.clear();
        let status = cmd.status()?;
        return Ok(status.code().unwrap_or(1));
    }

    secrets_for_mask.sort_by_key(|b| std::cmp::Reverse(b.len()));
    secrets_for_mask.dedup_by(|a, b| a.as_str() == b.as_str());

    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    resolved_env.clear();

    let out_handle = child
        .stdout
        .take()
        .map(|out| stream_redacted_pipe(out, io::stdout(), secrets_for_mask.clone()));
    let err_handle = child
        .stderr
        .take()
        .map(|err| stream_redacted_pipe(err, io::stderr(), secrets_for_mask.clone()));
    secrets_for_mask.clear();

    let status = child.wait()?;
    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }
    Ok(status.code().unwrap_or(1))
}

pub fn unlock_vault_session_for_run(
    db_path: &Path,
    master_password: &Zeroizing<String>,
) -> Result<VaultSession, DynError> {
    let cfg = AppConfig::for_db_file(db_path);
    let session = VaultSession::unlock(&cfg, master_password)?;
    if session.is_duress {
        // Keep Duress vaults indistinguishable in CLI errors (`BUG-019`).
        return Err("Vault unlock or secret resolution failed".into());
    }
    Ok(session)
}
