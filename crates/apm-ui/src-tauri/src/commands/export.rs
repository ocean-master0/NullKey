use std::path::PathBuf;

use apm_core::audit_log::append_sealed_audit_event;
use apm_services::behavioral_guard::SensitiveAction;
use apm_services::export::{
    CategoryScope, ExportTargetFormat, VaultExportFilter, decrypt_exported_file_with_vault,
    export_vault_selection_with_gate,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tauri::State;
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[derive(Debug, Clone, Deserialize)]
pub struct ExportVaultRequest {
    pub master_password: String,
    pub export_password: String,
    pub scope_kind: String, // "all" | "selected"
    #[serde(default)]
    pub password_mode: Option<String>, // "all" | "none" | "selected"
    #[serde(default)]
    pub selected_password_ids: Vec<i64>,
    #[serde(default)]
    pub note_mode: Option<String>, // "all" | "none" | "selected"
    #[serde(default)]
    pub selected_note_ids: Vec<i64>,
    #[serde(default)]
    pub backup_mode: Option<String>, // "all" | "none" | "selected"
    #[serde(default)]
    pub selected_backup_platform_ids: Vec<String>,
    #[serde(default)]
    pub card_mode: Option<String>, // "all" | "none" | "selected"
    #[serde(default)]
    pub selected_card_ids: Vec<String>,
    #[serde(default)]
    pub identity_mode: Option<String>, // "all" | "none" | "selected"
    #[serde(default)]
    pub selected_identity_ids: Vec<String>,
    pub format: String,
    #[serde(default)]
    pub include_notes: bool,
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportResult {
    pub exported_count: usize,
    pub output_path: String,
    pub format: String,
}

fn parse_i64_scope(mode: Option<&str>, ids: &[i64], default_all: bool) -> CategoryScope<i64> {
    match mode {
        Some("all") => CategoryScope::All,
        Some("none") => CategoryScope::None,
        Some("selected") => {
            if ids.is_empty() {
                CategoryScope::None
            } else {
                CategoryScope::Selected(ids.to_vec())
            }
        }
        _ => {
            if default_all {
                CategoryScope::All
            } else {
                CategoryScope::None
            }
        }
    }
}

fn parse_str_scope(mode: Option<&str>, ids: &[String], default_all: bool) -> CategoryScope<String> {
    match mode {
        Some("all") => CategoryScope::All,
        Some("none") => CategoryScope::None,
        Some("selected") => {
            if ids.is_empty() {
                CategoryScope::None
            } else {
                CategoryScope::Selected(ids.to_vec())
            }
        }
        _ => {
            if default_all {
                CategoryScope::All
            } else {
                CategoryScope::None
            }
        }
    }
}

#[tauri::command]
pub async fn export_vault(
    state: State<'_, ManagedState>,
    request: ExportVaultRequest,
) -> IpcResult<ExportResult> {
    let mp = Zeroizing::new(request.master_password);
    let ep = Zeroizing::new(request.export_password);

    let (detached_session, export_dir, start_epoch, start_profile) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
        let export_dir = st.config.paths.export_dir.clone();
        let epoch = st.lock_epoch;
        let profile = st.active_profile_id.clone();
        let session = st.require_session()?;
        (session.detached_clone()?, export_dir, epoch, profile)
    };

    let fmt = match request.format.as_str() {
        "txt" | "pq_txt" => ExportTargetFormat::EncryptedTxt,
        "pdf" => ExportTargetFormat::EncryptedPdf,
        "pqvault" => ExportTargetFormat::PqVault,
        other => {
            return Err(IpcError::new(
                "VALIDATION_ERROR",
                format!("Unsupported export format '{other}'"),
            ));
        }
    };

    let filter = if request.scope_kind == "all" {
        VaultExportFilter {
            passwords: CategoryScope::All,
            notes: if request.password_mode.is_none() && !request.include_notes {
                CategoryScope::None
            } else {
                CategoryScope::All
            },
            backup_platforms: CategoryScope::All,
            cards: CategoryScope::All,
            identities: CategoryScope::All,
        }
    } else {
        VaultExportFilter {
            passwords: parse_i64_scope(
                request.password_mode.as_deref(),
                &request.selected_password_ids,
                false,
            ),
            notes: parse_i64_scope(
                request.note_mode.as_deref(),
                &request.selected_note_ids,
                false,
            ),
            backup_platforms: parse_str_scope(
                request.backup_mode.as_deref(),
                &request.selected_backup_platform_ids,
                false,
            ),
            cards: parse_str_scope(
                request.card_mode.as_deref(),
                &request.selected_card_ids,
                false,
            ),
            identities: parse_str_scope(
                request.identity_mode.as_deref(),
                &request.selected_identity_ids,
                false,
            ),
        }
    };

    let ext = match fmt {
        ExportTargetFormat::EncryptedTxt => "enc.txt",
        ExportTargetFormat::EncryptedPdf => "pdf",
        ExportTargetFormat::PqVault => "pqvault",
    };

    let dest_path = match request.output_path.filter(|p| !p.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => {
            let ts = Utc::now().format("%Y%m%d_%H%M%S");
            export_dir.join(format!("vault_export_{ts}.{ext}"))
        }
    };

    let fmt_label = request.format.clone();
    let dest_job = dest_path.clone();
    let db_audit = detached_session.db.clone();
    let dek_audit = Zeroizing::new(*detached_session.dek());
    // Run blocking master-password KDF, export Argon2id, and file write off `state.0.write()`.
    let exported_count = tokio::task::spawn_blocking(move || {
        export_vault_selection_with_gate(&detached_session, &mp, &ep, &filter, fmt, &dest_job)
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("export task failed: {e}")))??;
    {
        let st = state.0.read().await;
        if st.lock_epoch != start_epoch || st.active_profile_id != start_profile {
            return Err(IpcError::vault_locked());
        }
    }
    let _ = append_sealed_audit_event(
        &db_audit,
        &dek_audit,
        "EXPORT_CREATED",
        "warn",
        &format!("Exported {exported_count} item(s) as {fmt_label}"),
    );

    Ok(ExportResult {
        exported_count,
        output_path: dest_path.to_string_lossy().into_owned(),
        format: fmt_label,
    })
}

#[tauri::command]
pub async fn export_decrypt_preview(
    state: State<'_, ManagedState>,
    file_path: String,
    password: String,
) -> IpcResult<String> {
    let pwd = Zeroizing::new(password);
    let (iters, keys_opt, start_epoch, start_profile) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let iters = st.config.security.pbkdf2_iterations;
        let epoch = st.lock_epoch;
        let profile = st.active_profile_id.clone();
        let session = st.require_session()?;
        (iters, Some(session.keys().clone_keys()?), epoch, profile)
    };
    let path = PathBuf::from(file_path.trim());
    // Run blocking export KDF/decryption off `state.0.write()`.
    let text = tokio::task::spawn_blocking(move || {
        decrypt_exported_file_with_vault(&path, &pwd, iters, keys_opt.as_ref())
    })
    .await
    .map_err(|e| IpcError::new("INTERNAL", format!("decrypt preview task failed: {e}")))??;
    {
        let st = state.0.read().await;
        if st.lock_epoch != start_epoch || st.active_profile_id != start_profile {
            return Err(IpcError::vault_locked());
        }
    }
    Ok(text.to_string())
}

#[tauri::command]
pub async fn import_preview(
    state: State<'_, ManagedState>,
    file_path: String,
    format_hint: Option<String>,
) -> IpcResult<apm_services::importer::ImportPreviewReport> {
    use apm_services::importer::{ImportFormatHint, preview_import};

    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let hint = match format_hint.as_deref().unwrap_or("auto") {
        "chrome_csv" => ImportFormatHint::ChromeCsv,
        "bitwarden_json" => ImportFormatHint::BitwardenJson,
        "keepass_xml" => ImportFormatHint::KeePassXml,
        "generic_csv" => ImportFormatHint::GenericCsv,
        _ => ImportFormatHint::Auto,
    };
    Ok(preview_import(
        &session.db,
        session.dek(),
        &PathBuf::from(file_path.trim()),
        hint,
    )?)
}

#[tauri::command]
pub async fn import_commit(
    state: State<'_, ManagedState>,
    file_path: String,
    format_hint: Option<String>,
    conflict_policy: Option<String>,
    shred_source: bool,
) -> IpcResult<apm_services::importer::ImportCommitResult> {
    use apm_services::importer::{ConflictPolicy, ImportFormatHint, commit_import};

    let mut st = state.0.write().await;
    st.touch_activity();
    st.record_behavioral_action(SensitiveAction::HighRiskWorkspaceOpen);
    let session = st.require_session()?;
    let hint = match format_hint.as_deref().unwrap_or("auto") {
        "chrome_csv" => ImportFormatHint::ChromeCsv,
        "bitwarden_json" => ImportFormatHint::BitwardenJson,
        "keepass_xml" => ImportFormatHint::KeePassXml,
        "generic_csv" => ImportFormatHint::GenericCsv,
        _ => ImportFormatHint::Auto,
    };
    let policy = match conflict_policy.as_deref().unwrap_or("skip") {
        "rename" => ConflictPolicy::Rename,
        "overwrite" => ConflictPolicy::Overwrite,
        _ => ConflictPolicy::Skip,
    };

    let res = commit_import(
        &session.db,
        session.dek(),
        &PathBuf::from(file_path.trim()),
        hint,
        policy,
        shred_source,
    )?;

    let _ = apm_core::audit_log::append_sealed_audit_event(
        &session.db,
        session.dek(),
        "IMPORT_COMMITTED",
        "warn",
        &format!(
            "Imported {} logins (+{} updated), {} notes (+{} updated), shredded={}",
            res.imported_passwords,
            res.updated_passwords,
            res.imported_notes,
            res.updated_notes,
            res.source_shredded
        ),
    );

    Ok(res)
}
