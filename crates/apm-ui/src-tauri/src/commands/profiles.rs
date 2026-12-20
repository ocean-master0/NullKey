use apm_core::audit_log::append_unsealed_audit_event;
use apm_core::auth::AuthAttemptTracker;
use apm_core::config::{AppConfig, PathConfig};
use apm_core::db::Database;
use tauri::{AppHandle, Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::profiles::{
    ProfileColor, ProfilesListResponse, ProfilesRegistry, profile_is_dir_accessible,
    profile_is_initialized,
};
use crate::state::{ManagedState, lock_vault_and_wipe};

async fn switch_internal(
    app: &AppHandle,
    managed: &ManagedState,
    profile_id: &str,
) -> IpcResult<ProfilesListResponse> {
    let exists_and_accessible = {
        let st = managed.0.read().await;
        let entry = st
            .registry
            .find(profile_id)
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Vault profile not found."))?;
        profile_is_dir_accessible(&entry.base_dir)
    };
    if !exists_and_accessible {
        return Err(IpcError::new(
            "DRIVE_UNAVAILABLE",
            "Target vault drive or folder is currently unavailable (reconnect drive first).",
        ));
    }

    lock_vault_and_wipe(&managed.0, Some(app), "profile_switch").await;

    let (resp, capture_protection) = {
        let mut st = managed.0.write().await;
        st.apply_profile_switch(profile_id);
        (
            st.registry.to_list_response(),
            st.capture_protection_enabled,
        )
    };
    if let Some(window) = app.get_webview_window("main") {
        let _ = crate::platform::set_capture_protection(&window, capture_protection);
    }

    let _ = app.emit("profile-switched", &resp);
    Ok(resp)
}

fn is_duress_active(st: &crate::state::AppState) -> bool {
    st.session.as_ref().is_some_and(|s| s.is_duress)
}

fn ensure_not_duress(st: &crate::state::AppState) -> IpcResult<()> {
    if is_duress_active(st) {
        return Err(IpcError::new(
            "OPERATION_UNAVAILABLE",
            "Profile management is unavailable for this session.",
        ));
    }
    Ok(())
}

#[tauri::command]
pub async fn profiles_list(state: State<'_, ManagedState>) -> IpcResult<ProfilesListResponse> {
    let st = state.0.read().await;
    let mut resp = st.registry.to_list_response();
    if is_duress_active(&st) {
        // Hide sibling real profiles during a Duress session (`BUG-011`).
        let active_id = st.active_profile_id.clone();
        resp.profiles.retain(|p| p.id == active_id);
        resp.active_profile_id = active_id;
    }
    Ok(resp)
}

#[tauri::command]
pub async fn profiles_create(
    app: AppHandle,
    state: State<'_, ManagedState>,
    name: String,
    color: Option<String>,
    custom_dir: Option<String>,
    switch_immediately: Option<bool>,
) -> IpcResult<ProfilesListResponse> {
    let parsed_color = ProfileColor::parse(color.as_deref().unwrap_or("emerald"));
    let created_id = {
        let mut st = state.0.write().await;
        ensure_not_duress(&st)?;
        let root = st.root_dir.clone();
        let entry = st.registry.register_profile(
            &root,
            &name,
            parsed_color,
            custom_dir.as_deref(),
            false,
        )?;
        entry.id
    };

    if switch_immediately.unwrap_or(true) {
        return switch_internal(&app, &state, &created_id).await;
    }

    let st = state.0.read().await;
    Ok(st.registry.to_list_response())
}

#[tauri::command]
pub async fn profiles_import_existing(
    app: AppHandle,
    state: State<'_, ManagedState>,
    name: String,
    color: Option<String>,
    existing_dir: String,
    switch_immediately: Option<bool>,
) -> IpcResult<ProfilesListResponse> {
    let parsed_color = ProfileColor::parse(color.as_deref().unwrap_or("sky"));
    let created_id = {
        let mut st = state.0.write().await;
        ensure_not_duress(&st)?;
        let root = st.root_dir.clone();
        let entry =
            st.registry
                .register_profile(&root, &name, parsed_color, Some(&existing_dir), true)?;
        entry.id
    };

    if switch_immediately.unwrap_or(true) {
        return switch_internal(&app, &state, &created_id).await;
    }

    let st = state.0.read().await;
    Ok(st.registry.to_list_response())
}

#[tauri::command]
pub async fn profiles_switch(
    app: AppHandle,
    state: State<'_, ManagedState>,
    profile_id: String,
) -> IpcResult<ProfilesListResponse> {
    {
        let st = state.0.read().await;
        ensure_not_duress(&st)?;
    }
    switch_internal(&app, &state, &profile_id).await
}

#[tauri::command]
pub async fn profiles_rename(
    app: AppHandle,
    state: State<'_, ManagedState>,
    profile_id: String,
    new_name: String,
    new_color: Option<String>,
) -> IpcResult<ProfilesListResponse> {
    let resp = {
        let mut st = state.0.write().await;
        ensure_not_duress(&st)?;
        let valid_name = st.registry.validate_name(&new_name, Some(&profile_id))?;
        let parsed_color = new_color.as_deref().map(ProfileColor::parse);
        let root = st.root_dir.clone();
        {
            let entry = st
                .registry
                .find_mut(&profile_id)
                .ok_or_else(|| IpcError::new("NOT_FOUND", "Vault profile not found."))?;
            entry.name = valid_name;
            if let Some(c) = parsed_color {
                entry.color = c;
            }
        }
        st.registry.save(&root)?;
        st.registry.to_list_response()
    };
    let _ = app.emit("profile-switched", &resp);
    Ok(resp)
}

#[tauri::command]
pub async fn profiles_delete(
    app: AppHandle,
    state: State<'_, ManagedState>,
    profile_id: String,
    mode: Option<String>,
    master_password: String,
) -> IpcResult<ProfilesListResponse> {
    let pwd = Zeroizing::new(master_password);
    let delete_files = mode.as_deref() == Some("delete_files");

    let (target, pbkdf2_iters, needs_verify) = {
        let mut st = state.0.write().await;
        ensure_not_duress(&st)?;
        if st.registry.profiles.len() <= 1 {
            return Err(IpcError::new(
                "VALIDATION_ERROR",
                "Cannot delete the only remaining vault profile.",
            ));
        }
        let target = st
            .registry
            .find(&profile_id)
            .cloned()
            .ok_or_else(|| IpcError::new("NOT_FOUND", "Vault profile not found."))?;
        let max_attempts = st.config.security.max_login_attempts;
        st.login_trackers
            .entry(profile_id.clone())
            .or_insert_with(|| AuthAttemptTracker::new(max_attempts))
            .check_ready()
            .map_err(IpcError::from)?;
        let iters = AppConfig::load(&target.base_dir)
            .map(|c| c.security.pbkdf2_iterations)
            .unwrap_or(st.config.security.pbkdf2_iterations);
        let needs_verify =
            profile_is_dir_accessible(&target.base_dir) && profile_is_initialized(&target.base_dir);
        (target, iters, needs_verify)
    };

    if needs_verify {
        let target_clone = target.clone();
        let pwd_clone = Zeroizing::new((*pwd).clone());
        let verify_res = tokio::task::spawn_blocking(move || {
            ProfilesRegistry::verify_target_master_password_with_iters(
                &target_clone,
                &pwd_clone,
                iters_or(pbkdf2_iters),
            )
        })
        .await
        .map_err(|e| IpcError::new("AUTH_ERROR", format!("Verification task error: {e}")))?;

        if let Err(_auth_err) = verify_res {
            let mut st = state.0.write().await;
            let max_attempts = st.config.security.max_login_attempts;
            let tracker_err = st
                .login_trackers
                .entry(profile_id.clone())
                .or_insert_with(|| AuthAttemptTracker::new(max_attempts))
                .record_failure();
            let db_path = PathConfig::from_base(&target.base_dir).db_path();
            if db_path.is_file()
                && let Ok(db) = Database::open(db_path)
            {
                let _ = append_unsealed_audit_event(
                    &db,
                    "PROFILE_DELETE_AUTH_FAILED",
                    "critical",
                    "Failed Master Password verification on profile removal",
                );
            }
            return Err(IpcError::from(tracker_err));
        }
    }

    let was_active = {
        let mut st = state.0.write().await;
        if let Some(t) = st.login_trackers.get_mut(&profile_id) {
            t.reset();
        }
        st.active_profile_id == profile_id
    };

    if was_active {
        lock_vault_and_wipe(&state.0, Some(&app), "profile_deleted").await;
    }

    let (resp, capture_protection, switch_needed) = {
        let mut st = state.0.write().await;
        // Re-check whether target became active during verification/lock gap (`BUG-010`).
        let now_active = st.active_profile_id == profile_id;
        let root = st.root_dir.clone();
        let next_active =
            st.registry
                .remove_profile_entry_verified(&root, &profile_id, delete_files)?;
        st.login_trackers.remove(&profile_id);
        st.totp_trackers.remove(&profile_id);
        if was_active || now_active {
            st.apply_profile_switch(&next_active);
        }
        (
            st.registry.to_list_response(),
            st.capture_protection_enabled,
            was_active || now_active,
        )
    };
    if switch_needed && let Some(window) = app.get_webview_window("main") {
        let _ = crate::platform::set_capture_protection(&window, capture_protection);
    }

    let _ = app.emit("profile-switched", &resp);
    Ok(resp)
}

fn iters_or(v: u32) -> u32 {
    v.max(1)
}
