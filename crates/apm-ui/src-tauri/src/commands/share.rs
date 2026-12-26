use apm_core::audit_log::append_sealed_audit_event;
use apm_core::notes::{get_decrypted_note, list_note_summaries};
use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use apm_services::sharing::{
    LINK_EXPIRY_SECONDS, OTP_EXPIRY_SECONDS, OtpExpiryMode, ShareAdminDashboardView,
    ShareAdminEntryView, ShareCreateOptions, ShareLinkInfo, ShareNoteItem, SharePasswordItem,
    SharingService, find_cloudflared_binary, format_notes_for_share, format_passwords_for_share,
    install_cloudflared_binary,
};
use serde::Serialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[derive(Debug, Clone, Serialize)]
pub struct ShareStatusView {
    pub running: bool,
    pub active_count: usize,
    pub public_url: Option<String>,
    pub local_url: Option<String>,
    pub cloudflared_available: bool,
    pub cloudflared_path: Option<String>,
}

#[tauri::command]
pub async fn share_status(state: State<'_, ManagedState>) -> IpcResult<ShareStatusView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    if session.is_duress {
        return Ok(ShareStatusView {
            running: false,
            active_count: 0,
            public_url: None,
            local_url: None,
            cloudflared_available: false,
            cloudflared_path: None,
        });
    }
    let cf = find_cloudflared_binary();
    let Some(ref srv) = st.sharing else {
        return Ok(ShareStatusView {
            running: false,
            active_count: 0,
            public_url: None,
            local_url: None,
            cloudflared_available: cf.is_some(),
            cloudflared_path: cf.map(|p| p.to_string_lossy().into_owned()),
        });
    };
    Ok(ShareStatusView {
        running: srv.is_running(),
        active_count: srv.active_count(),
        public_url: srv.public_url().map(ToString::to_string),
        local_url: srv.bound_addr().map(|a| format!("http://{a}")),
        cloudflared_available: cf.is_some(),
        cloudflared_path: cf.map(|p| p.to_string_lossy().into_owned()),
    })
}

#[tauri::command]
pub async fn share_install_cloudflared(state: State<'_, ManagedState>) -> IpcResult<String> {
    {
        let mut st = state.0.write().await;
        st.touch_activity();
        let session = st.require_session()?;
        if session.is_duress {
            return Err(IpcError::new(
                "SHARING_ERROR",
                "Cloudflare tunnel installation is unavailable in this session.",
            ));
        }
    }
    let path = install_cloudflared_binary().await?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn share_create(
    state: State<'_, ManagedState>,
    kind: String,
    password_ids: Vec<i64>,
    note_ids: Vec<i64>,
    enable_tunnel: bool,
    label: Option<String>,
    link_expiry_seconds: Option<u64>,
    match_link_expiry: Option<bool>,
    max_views: Option<u32>,
) -> IpcResult<ShareLinkInfo> {
    let (secret_payload, item_summary, start_profile, start_epoch, share_op_lock) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let share_op_lock = st.share_op_lock.clone();
        let start_profile = st.active_profile_id.clone();
        let start_epoch = st.lock_epoch;
        let session = st.require_session()?;
        if session.is_duress && enable_tunnel {
            return Err(IpcError::new(
                "SHARING_ERROR",
                "Global Cloudflare tunnel sharing is disabled in this session.",
            ));
        }
        let dek = session.dek();

        let mut parts: Vec<String> = Vec::new();
        let mut pwd_count = 0usize;
        let mut note_count = 0usize;
        if kind == "passwords" || kind == "everything" {
            let ids = if kind == "everything" {
                list_password_summaries(&session.db, dek)?
                    .into_iter()
                    .filter(|p| !p.quarantined)
                    .map(|p| p.id)
                    .collect::<Vec<_>>()
            } else {
                password_ids
            };
            let mut items = Vec::new();
            for id in ids {
                if let Ok(entry) = get_decrypted_password(&session.db, dek, id) {
                    items.push(SharePasswordItem {
                        website: entry.website,
                        username: entry.username,
                        password: entry.password.to_string(),
                        notes: entry.notes.to_string(),
                    });
                }
            }
            pwd_count = items.len();
            if !items.is_empty() {
                parts.push(format_passwords_for_share(&items).to_string());
            }
        }

        if kind == "notes" || kind == "everything" {
            let ids = if kind == "everything" {
                list_note_summaries(&session.db, dek)?
                    .into_iter()
                    .filter(|n| !n.quarantined)
                    .map(|n| n.id)
                    .collect::<Vec<_>>()
            } else {
                note_ids
            };
            let mut items = Vec::new();
            for id in ids {
                if let Ok(note) = get_decrypted_note(&session.db, dek, id) {
                    items.push(ShareNoteItem {
                        title: note.title,
                        content: note.content.to_string(),
                        updated_at: note.updated_at,
                    });
                }
            }
            note_count = items.len();
            if !items.is_empty() {
                parts.push(format_notes_for_share(&items).to_string());
            }
        }

        if parts.is_empty() {
            return Err(IpcError::new(
                "VALIDATION_ERROR",
                "Select at least one password or note to share.",
            ));
        }
        let summary_parts: Vec<String> = [
            (pwd_count > 0).then(|| {
                format!(
                    "{} password{}",
                    pwd_count,
                    if pwd_count == 1 { "" } else { "s" }
                )
            }),
            (note_count > 0).then(|| {
                format!(
                    "{} note{}",
                    note_count,
                    if note_count == 1 { "" } else { "s" }
                )
            }),
        ]
        .into_iter()
        .flatten()
        .collect();
        (
            Zeroizing::new(parts.join("\n")),
            summary_parts.join(", "),
            start_profile,
            start_epoch,
            share_op_lock,
        )
    };

    let options = ShareCreateOptions {
        label,
        item_summary: Some(item_summary),
        link_expiry_seconds: link_expiry_seconds.unwrap_or(LINK_EXPIRY_SECONDS),
        otp_expiry_mode: if match_link_expiry.unwrap_or(true) {
            OtpExpiryMode::MatchLinkExpiry
        } else {
            OtpExpiryMode::CustomSeconds(OTP_EXPIRY_SECONDS)
        },
        max_views: max_views.unwrap_or(1),
    };

    // Serialize share service mutations and verify same unlocked profile/epoch before re-attaching (`BUG-015`).
    let _op_guard = share_op_lock.lock().await;
    let mut srv = {
        let mut st = state.0.write().await;
        if st.session.is_none()
            || st.active_profile_id != start_profile
            || st.lock_epoch != start_epoch
        {
            return Err(IpcError::vault_locked());
        }
        st.sharing.take().unwrap_or_else(SharingService::new)
    };

    if let Err(err) = srv
        .start_service_with_public(enable_tunnel, enable_tunnel)
        .await
    {
        let keep = {
            let mut st = state.0.write().await;
            if st.session.is_some()
                && st.active_profile_id == start_profile
                && st.lock_epoch == start_epoch
            {
                st.sharing = Some(srv);
                true
            } else {
                false
            }
        };
        let _ = keep;
        return Err(IpcError::from(err));
    }

    let info_res = srv
        .create_shared_link_with_options(&secret_payload, options)
        .await;
    {
        let mut st = state.0.write().await;
        if st.active_profile_id == start_profile
            && st.lock_epoch == start_epoch
            && let Ok(session) = st.require_session()
        {
            if let Ok(ref info) = info_res {
                let _ = append_sealed_audit_event(
                    &session.db,
                    session.dek(),
                    "SHARE_LINK_CREATED",
                    "warn",
                    &format!(
                        "Created share {} (ttl={}s, max_views={}, public={})",
                        info.share_id,
                        info.link_expiry_seconds,
                        info.max_views,
                        info.public_available
                    ),
                );
            }
            st.sharing = Some(srv);
        } else {
            drop(st);
            srv.stop_service().await;
            return Err(IpcError::vault_locked());
        }
    }
    Ok(info_res?)
}

#[tauri::command]
pub async fn share_list(state: State<'_, ManagedState>) -> IpcResult<ShareAdminDashboardView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    if session.is_duress {
        return Ok(ShareAdminDashboardView {
            running: false,
            active_count: 0,
            public_url: None,
            local_url: None,
            active: Vec::new(),
            history: Vec::new(),
        });
    }
    Ok(st
        .sharing
        .as_ref()
        .map(SharingService::list_admin_dashboard)
        .unwrap_or(ShareAdminDashboardView {
            running: false,
            active_count: 0,
            public_url: None,
            local_url: None,
            active: Vec::new(),
            history: Vec::new(),
        }))
}

#[tauri::command]
pub async fn share_revoke(state: State<'_, ManagedState>, share_id: String) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    if session.is_duress {
        return Ok(false);
    }
    let revoked = st
        .sharing
        .as_ref()
        .is_some_and(|srv| srv.revoke_share(&share_id));
    if revoked {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SHARE_LINK_REVOKED",
            "warn",
            &format!("Revoked share link {share_id}"),
        );
    }
    Ok(revoked)
}

#[tauri::command]
pub async fn share_revoke_all(state: State<'_, ManagedState>) -> IpcResult<usize> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    if session.is_duress {
        return Ok(0);
    }
    let count = st
        .sharing
        .as_ref()
        .map_or(0, SharingService::revoke_all_shares);
    if count > 0 {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "SHARE_ALL_REVOKED",
            "warn",
            &format!("Revoked {count} active share link(s)"),
        );
    }
    Ok(count)
}

#[tauri::command]
pub async fn share_extend(
    state: State<'_, ManagedState>,
    share_id: String,
    add_seconds: u64,
) -> IpcResult<ShareAdminEntryView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    if session.is_duress {
        return Err(IpcError::new(
            "SHARING_ERROR",
            "Share management is unavailable in this session.",
        ));
    }
    let srv = st
        .sharing
        .as_ref()
        .ok_or_else(|| IpcError::new("SHARING_ERROR", "Share server is not running."))?;
    let updated = srv.extend_share(&share_id, add_seconds)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "SHARE_LINK_EXTENDED",
        "warn",
        &format!("Extended share {share_id} by {add_seconds}s"),
    );
    Ok(updated)
}

#[tauri::command]
pub async fn share_regenerate_otp(
    state: State<'_, ManagedState>,
    share_id: String,
) -> IpcResult<ShareAdminEntryView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    if session.is_duress {
        return Err(IpcError::new(
            "SHARING_ERROR",
            "Share management is unavailable in this session.",
        ));
    }
    let srv = st
        .sharing
        .as_ref()
        .ok_or_else(|| IpcError::new("SHARING_ERROR", "Share server is not running."))?;
    let updated = srv.regenerate_otp(&share_id)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "SHARE_OTP_REGENERATED",
        "warn",
        &format!("Regenerated OTP for share {share_id}"),
    );
    Ok(updated)
}

#[tauri::command]
pub async fn share_clear_history(state: State<'_, ManagedState>) -> IpcResult<usize> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    if session.is_duress {
        return Ok(0);
    }
    Ok(st.sharing.as_ref().map_or(0, SharingService::clear_history))
}

#[tauri::command]
pub async fn share_stop_server(state: State<'_, ManagedState>) -> IpcResult<bool> {
    let srv = {
        let mut st = state.0.write().await;
        st.touch_activity();
        st.sharing.take()
    };
    if let Some(mut s) = srv {
        s.stop_service().await;
    }
    Ok(true)
}
