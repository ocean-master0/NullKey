use apm_core::cards::{get_decrypted_card, list_card_summaries};
use apm_core::custom_fields::{
    CustomFieldType, ParentKind, get_custom_field_by_label, list_all_custom_fields,
};
use apm_core::identities::{get_decrypted_identity, list_identity_summaries};
use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use apm_services::behavioral_guard::SensitiveAction;
use apm_services::site_totp::generate_current_otp;
use serde::Serialize;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use crate::commands::passwords::CopySecretResponse;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;
use crate::tray::hide_quick_launcher;

#[derive(Debug, Clone, Serialize)]
pub struct LauncherContextView {
    pub locked: bool,
    pub twofa_required: bool,
    pub autotype_enabled: bool,
    pub shortcut: String,
    pub target_title: Option<String>,
    pub target_process: Option<String>,
    pub has_target: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LauncherSearchItem {
    pub id: String,
    pub kind: String, // "password" | "card" | "identity" | "custom"
    pub title: String,
    pub subtitle: String,
    pub has_totp: bool,
    pub can_autotype: bool,
    pub score: i32,
    pub custom_parent_kind: Option<String>,
    pub custom_parent_id: Option<String>,
    pub custom_label: Option<String>,
}

fn extract_target_keywords(target_title: Option<&str>) -> Vec<String> {
    let Some(raw) = target_title else {
        return Vec::new();
    };
    raw.split(|c: char| !c.is_ascii_alphanumeric() && c != '.')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            s.len() >= 3
                && !matches!(
                    s.as_str(),
                    "sign"
                        | "login"
                        | "auth"
                        | "account"
                        | "google"
                        | "chrome"
                        | "edge"
                        | "firefox"
                        | "mozilla"
                        | "microsoft"
                        | "windows"
                        | "page"
                        | "com"
                        | "org"
                        | "net"
                )
        })
        .collect()
}

pub fn compute_launcher_score(
    title: &str,
    subtitle: &str,
    query: &str,
    target_keywords: &[String],
) -> Option<i32> {
    let t_low = title.to_ascii_lowercase();
    let s_low = subtitle.to_ascii_lowercase();
    let mut score = 0i32;

    if !query.is_empty() {
        if t_low == query {
            score += 200;
        } else if t_low.starts_with(query) {
            score += 140;
        } else if t_low.contains(query) {
            score += 100;
        } else if s_low.contains(query) {
            score += 65;
        } else {
            return None;
        }
    }

    for kw in target_keywords {
        if t_low.contains(kw) {
            score += 95;
        } else if s_low.contains(kw) {
            score += 45;
        }
    }

    Some(score)
}

#[tauri::command]
pub async fn launcher_get_context(
    state: State<'_, ManagedState>,
) -> IpcResult<LauncherContextView> {
    let st = state.0.read().await;
    Ok(LauncherContextView {
        locked: st.session.is_none(),
        twofa_required: st.pending_totp.is_some(),
        autotype_enabled: st.autotype_enabled,
        shortcut: st.launcher_shortcut.clone(),
        target_title: st.launcher_target.as_ref().map(|t| t.title.clone()),
        target_process: st.launcher_target.as_ref().map(|t| t.process_name.clone()),
        has_target: st.launcher_target.as_ref().is_some_and(|t| t.hwnd != 0),
    })
}

#[tauri::command]
pub async fn launcher_search(
    state: State<'_, ManagedState>,
    query: Option<String>,
) -> IpcResult<Vec<LauncherSearchItem>> {
    let mut st = state.0.write().await;
    if st.session.is_none() {
        return Ok(Vec::new());
    }
    st.touch_activity();
    let target_title = st.launcher_target.as_ref().map(|t| t.title.clone());
    let kws = extract_target_keywords(target_title.as_deref());
    let q = query.unwrap_or_default().trim().to_ascii_lowercase();

    let session = st.require_session()?;
    let dek = session.dek();
    let pwds = list_password_summaries(&session.db, dek)?;
    let cards = list_card_summaries(&session.db, dek)?;
    let idents = list_identity_summaries(&session.db, dek)?;

    let mut out = Vec::new();
    for p in &pwds {
        if p.quarantined {
            continue;
        }
        if let Some(score) = compute_launcher_score(&p.website, &p.username, &q, &kws) {
            out.push(LauncherSearchItem {
                id: p.id.to_string(),
                kind: "password".into(),
                title: p.website.clone(),
                subtitle: p.username.clone(),
                has_totp: p.has_totp,
                can_autotype: true,
                score: score + 5,
                custom_parent_kind: None,
                custom_parent_id: None,
                custom_label: None,
            });
        }
    }

    for c in &cards {
        let sub = format!(
            "{} •••• {} ({}/{})",
            c.brand, c.last4, c.exp_month, c.exp_year
        );
        if let Some(score) = compute_launcher_score(&c.title, &sub, &q, &kws) {
            out.push(LauncherSearchItem {
                id: c.id.clone(),
                kind: "card".into(),
                title: c.title.clone(),
                subtitle: sub,
                has_totp: false,
                can_autotype: false,
                score,
                custom_parent_kind: None,
                custom_parent_id: None,
                custom_label: None,
            });
        }
    }

    for i in &idents {
        if let Some(score) = compute_launcher_score(&i.title, &i.subtitle, &q, &kws) {
            out.push(LauncherSearchItem {
                id: i.id.clone(),
                kind: "identity".into(),
                title: i.title.clone(),
                subtitle: i.subtitle.clone(),
                has_totp: false,
                can_autotype: false,
                score,
                custom_parent_kind: None,
                custom_parent_id: None,
                custom_label: None,
            });
        }
    }

    if !q.is_empty()
        && let Ok(cfs) = list_all_custom_fields(&session.db, dek)
    {
        for (pk, parent_id, cf) in cfs {
            let sub = format!(
                "Custom ({}) on {} #{}",
                cf.field_type.as_str(),
                pk.as_str(),
                parent_id
            );
            if let Some(score) = compute_launcher_score(&cf.label, &sub, &q, &kws) {
                out.push(LauncherSearchItem {
                    id: cf.id,
                    kind: "custom".into(),
                    title: cf.label.clone(),
                    subtitle: sub,
                    has_totp: cf.field_type == CustomFieldType::Totp,
                    can_autotype: false,
                    score,
                    custom_parent_kind: Some(pk.as_str().to_string()),
                    custom_parent_id: Some(parent_id),
                    custom_label: Some(cf.label),
                });
            }
        }
    }

    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.title.cmp(&b.title)));
    out.truncate(25);
    Ok(out)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn launcher_copy_field(
    app: AppHandle,
    state: State<'_, ManagedState>,
    kind: String,
    id: String,
    field: String,
    custom_parent_kind: Option<String>,
    custom_parent_id: Option<String>,
    custom_label: Option<String>,
    hide_after: Option<bool>,
) -> IpcResult<CopySecretResponse> {
    let (secret, label, clipboard) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        if kind == "password" {
            let pid: i64 = id
                .parse()
                .map_err(|_| IpcError::new("VALIDATION_ERROR", "Invalid password ID."))?;
            st.record_behavioral_action(SensitiveAction::SecretRevealOrCopy { item_id: pid });
        }
        let session = st.require_session()?;
        let dek = session.dek();

        let (val, copy_label): (Zeroizing<String>, String) = match kind.as_str() {
            "password" => {
                let pid: i64 = id
                    .parse()
                    .map_err(|_| IpcError::new("VALIDATION_ERROR", "Invalid password ID."))?;
                let dec = get_decrypted_password(&session.db, dek, pid)?;
                match field.as_str() {
                    "username" => (
                        Zeroizing::new(dec.username),
                        format!("{} username", dec.website),
                    ),
                    "totp" => {
                        let cfg = dec.totp_config.ok_or_else(|| {
                            IpcError::new("NO_TOTP", "No 2FA TOTP configured on this entry.")
                        })?;
                        let otp = generate_current_otp(&cfg)?;
                        (Zeroizing::new(otp.code), format!("{} 2FA OTP", dec.website))
                    }
                    _ => (dec.password, format!("{} password", dec.website)),
                }
            }
            "card" => {
                let dec = get_decrypted_card(&session.db, dek, &id)?;
                match field.as_str() {
                    "cvv" => (dec.cvv, format!("{} CVV", dec.title)),
                    "pin" => (dec.pin, format!("{} PIN", dec.title)),
                    "cardholder" => (
                        Zeroizing::new(dec.cardholder),
                        format!("{} cardholder", dec.title),
                    ),
                    "number" | "secret" => (dec.number, format!("{} number", dec.title)),
                    other => {
                        return Err(IpcError::new(
                            "VALIDATION_ERROR",
                            format!("Unknown card field '{other}'."),
                        ));
                    }
                }
            }
            "identity" => {
                let dec = get_decrypted_identity(&session.db, dek, &id)?;
                let target_field = if field == "secret" {
                    match dec.payload.kind() {
                        apm_core::identities::IdentityKind::Wifi => "password",
                        _ => "document_number",
                    }
                } else {
                    field.as_str()
                };
                let raw = dec
                    .payload
                    .get_field(target_field)
                    .or_else(|| dec.payload.get_field("full_name"))
                    .unwrap_or("");
                if raw.is_empty() {
                    return Err(IpcError::new("EMPTY_FIELD", "Identity field is empty."));
                }
                (
                    Zeroizing::new(raw.to_string()),
                    format!("{} {}", dec.title, target_field),
                )
            }
            "custom" => {
                let pk = ParentKind::parse(custom_parent_kind.as_deref().unwrap_or(""))?;
                let pid = custom_parent_id.unwrap_or_default();
                let lbl = custom_label.unwrap_or_default();
                let cf = get_custom_field_by_label(&session.db, dek, pk, &pid, &lbl)?
                    .ok_or_else(|| IpcError::new("NOT_FOUND", "Custom field not found."))?;
                let val = match cf.field_type {
                    CustomFieldType::Totp => Zeroizing::new(generate_current_otp(&cf.value)?.code),
                    _ => cf.value,
                };
                (val, format!("Custom: {}", cf.label))
            }
            other => {
                return Err(IpcError::new(
                    "VALIDATION_ERROR",
                    format!("Unsupported launcher kind '{other}'"),
                ));
            }
        };

        if val.is_empty() {
            return Err(IpcError::new("EMPTY_FIELD", "Selected field is empty."));
        }
        (val, copy_label, st.clipboard.clone())
    };

    let (ttl, generation) = clipboard
        .copy_secret(
            &secret,
            &label,
            DEFAULT_CLIPBOARD_CLEAR_SECS,
            Some(app.clone()),
        )
        .map_err(|e| IpcError::new("CLIPBOARD_ERROR", e))?;

    if hide_after.unwrap_or(true) {
        hide_quick_launcher(&state.0, &app).await;
    }

    Ok(CopySecretResponse {
        copied: true,
        auto_clear_seconds: ttl,
        generation,
    })
}

#[tauri::command]
pub async fn launcher_auto_type(
    app: AppHandle,
    state: State<'_, ManagedState>,
    kind: String,
    id: String,
    pattern: Option<String>,
) -> IpcResult<bool> {
    if kind != "password" {
        return Err(IpcError::new(
            "VALIDATION_ERROR",
            "Auto-Type currently supports login entries (use Copy on cards/identities).",
        ));
    }
    let pid: i64 = id
        .parse()
        .map_err(|_| IpcError::new("VALIDATION_ERROR", "Invalid password ID."))?;

    let (target, username, password, totp, seq, start_epoch) = {
        let mut st = state.0.write().await;
        if !st.autotype_enabled {
            return Err(IpcError::new(
                "AUTOTYPE_DISABLED",
                "Keyboard Auto-Type is opt-in. Enable it inside Settings -> System Tray & Launcher.",
            ));
        }
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::SecretRevealOrCopy { item_id: pid });
        let target = st.launcher_target.clone().ok_or_else(|| {
            IpcError::new(
                "NO_TARGET",
                "No external window captured. Press the global shortcut over your browser/terminal first.",
            )
        })?;
        if target.hwnd == 0 {
            return Err(IpcError::new(
                "NO_TARGET",
                "Captured target window handle is invalid.",
            ));
        }
        let session = st.require_session()?;
        let dec = get_decrypted_password(&session.db, session.dek(), pid)?;
        let otp_opt = dec
            .totp_config
            .as_deref()
            .and_then(|cfg| generate_current_otp(cfg).ok())
            .map(|c| Zeroizing::new(c.code));
        let seq = pattern
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "{USERNAME}{TAB}{PASSWORD}".to_string());
        (
            target,
            Zeroizing::new(dec.username),
            dec.password,
            otp_opt,
            seq,
            st.lock_epoch,
        )
    };

    hide_quick_launcher(&state.0, &app).await;

    // Re-check lock_epoch and behavioral step-up before executing SendInput (`BUG-012` / `P2-15`).
    {
        let st = state.0.read().await;
        if st.require_session().is_err() || st.lock_epoch != start_epoch {
            return Err(IpcError::vault_locked());
        }
    }

    let res = tokio::task::spawn_blocking(move || {
        crate::platform::execute_autotype(
            &target,
            &seq,
            &username,
            &password,
            totp.as_deref().map(String::as_str),
        )
    })
    .await
    .map_err(|e| IpcError::new("AUTOTYPE_ERROR", format!("Auto-Type worker panicked: {e}")))?;

    res.map_err(|e| IpcError::new("AUTOTYPE_ERROR", e))?;
    Ok(true)
}

#[tauri::command]
pub async fn launcher_hide(app: AppHandle, state: State<'_, ManagedState>) -> IpcResult<bool> {
    hide_quick_launcher(&state.0, &app).await;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{compute_launcher_score, extract_target_keywords};

    #[test]
    fn launcher_promotes_entries_matching_active_browser_window_title() {
        let kws = extract_target_keywords(Some("Sign in to GitHub · GitHub - Google Chrome"));
        assert!(kws.contains(&"github".to_string()));
        let gh_score = compute_launcher_score("github.com", "alice", "", &kws).unwrap();
        let aws_score = compute_launcher_score("aws.amazon.com", "ops", "", &kws).unwrap();
        assert!(gh_score > aws_score);
    }
}
