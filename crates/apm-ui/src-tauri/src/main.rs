#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod clipboard;
mod commands;
mod error;
mod platform;
mod profiles;
mod protocol_nksafe;
mod state;
mod tray;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use apm_core::logging::init_logging;
use state::{AppState, ManagedState, SharedState, lock_vault_and_wipe, spawn_idle_monitor};
use tauri::{Manager, WindowEvent};
use tokio::sync::{RwLock, mpsc};

fn resolve_base_dir() -> (PathBuf, bool) {
    if let Ok(explicit) = std::env::var("APM_BASE_DIR")
        && !explicit.trim().is_empty()
    {
        return (PathBuf::from(explicit), false);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("data").join("passwords.db").exists() {
        return (cwd, false);
    }
    (dirs_fallback(&cwd), true)
}

#[cfg(windows)]
fn dirs_fallback(cwd: &std::path::Path) -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA")
        && !appdata.trim().is_empty()
    {
        return PathBuf::from(appdata).join("NullKey");
    }
    cwd.to_path_buf()
}

#[cfg(not(windows))]
fn dirs_fallback(cwd: &std::path::Path) -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".nullkey");
    }
    cwd.to_path_buf()
}

#[cfg(windows)]
fn legacy_appdata_dir() -> Option<PathBuf> {
    std::env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|appdata| PathBuf::from(appdata).join("AdvancedPasswordManagerV2"))
}

#[cfg(not(windows))]
fn legacy_appdata_dir() -> Option<PathBuf> {
    std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|home| PathBuf::from(home).join(".apm-v2"))
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            if entry.file_name() == "logs" {
                continue;
            }
            copy_dir_recursive(&from, &to)?;
        } else if file_type.is_file() && !to.exists() {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Migrates an existing legacy vault directory (`AdvancedPasswordManagerV2` / `.apm-v2`) into the
/// new `NullKey` directory if the target vault database does not yet exist. Non-destructive copy.
fn migrate_legacy_dir_if_needed(legacy_dir: &std::path::Path, target_dir: &std::path::Path) {
    if legacy_dir == target_dir {
        return;
    }
    let target_db = target_dir.join("data").join("passwords.db");
    let legacy_db = legacy_dir.join("data").join("passwords.db");
    if target_db.exists() || !legacy_db.exists() {
        return;
    }
    if let Err(err) = copy_dir_recursive(legacy_dir, target_dir) {
        eprintln!(
            "Failed to migrate legacy vault from {} to {}: {err}",
            legacy_dir.display(),
            target_dir.display()
        );
    }
}

fn main() {
    let (base_dir, used_fallback) = resolve_base_dir();
    if used_fallback && let Some(legacy_dir) = legacy_appdata_dir() {
        migrate_legacy_dir_if_needed(&legacy_dir, &base_dir);
    }
    let app_state = AppState::from_base_dir(base_dir);
    apm_core::crash_report::install_panic_hook(
        app_state.config.paths.log_dir.clone(),
        "rust_panic",
    );
    let _log_guard = init_logging(&app_state.config.paths.log_dir);

    let shared: SharedState = Arc::new(RwLock::new(app_state));
    let managed = ManagedState(Arc::clone(&shared));
    let shared_setup = Arc::clone(&shared);
    let shared_win = Arc::clone(&shared);
    let shared_proto = Arc::clone(&shared);

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .register_uri_scheme_protocol("nksafe", move |_ctx, request| {
            protocol_nksafe::handle_nksafe_request(&shared_proto, &request)
        })
        .manage(managed)
        .on_window_event(move |window, event| {
            let label = window.label().to_string();
            if let WindowEvent::CloseRequested { api, .. } = event {
                if label == "main" {
                    // Use non-blocking `try_read()` on the Win32 UI thread to avoid freezing/deadlocking (`BUG-042`).
                    let (minimize_to_tray, lock_on_min, quit_req) = match shared_win.try_read() {
                        Ok(st) => (
                            st.minimize_to_tray,
                            st.lock_on_minimize,
                            st.tray_quit_requested.load(Ordering::Acquire),
                        ),
                        Err(_) => (true, true, false),
                    };
                    if minimize_to_tray && !quit_req {
                        api.prevent_close();
                        let _ = window.hide();
                        if lock_on_min {
                            let shared_lock = Arc::clone(&shared_win);
                            let app_lock = window.app_handle().clone();
                            tauri::async_runtime::spawn(async move {
                                lock_vault_and_wipe(&shared_lock, Some(&app_lock), "minimize_lock")
                                    .await;
                            });
                        }
                    }
                } else if label == "launcher" {
                    api.prevent_close();
                    let shared_hide = Arc::clone(&shared_win);
                    let app_hide = window.app_handle().clone();
                    tauri::async_runtime::spawn(async move {
                        tray::hide_quick_launcher(&shared_hide, &app_hide).await;
                    });
                }
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            tray::init_system_tray(app, Arc::clone(&shared_setup))?;
            spawn_idle_monitor(Arc::clone(&shared_setup), handle.clone());
            commands::quantum_safe::spawn_safe_tamper_monitor(
                Arc::clone(&shared_setup),
                handle.clone(),
            );

            let initial_shortcut = tauri::async_runtime::block_on(async {
                shared_setup.read().await.launcher_shortcut.clone()
            });
            let (suspend_tx, mut suspend_rx) = mpsc::unbounded_channel();
            let (hk_ctrl, hk_status) =
                platform::spawn_sleep_and_hotkey_listener(suspend_tx, &initial_shortcut);
            tauri::async_runtime::block_on(async {
                let mut st = shared_setup.write().await;
                st.hotkey_controller = Some(hk_ctrl);
                st.hotkey_status = hk_status;
            });

            let shared_suspend = Arc::clone(&shared_setup);
            let handle_suspend = handle.clone();
            tauri::async_runtime::spawn(async move {
                while let Some(ev) = suspend_rx.recv().await {
                    match ev {
                        platform::SleepOrSessionEvent::SystemSuspend => {
                            lock_vault_and_wipe(
                                &shared_suspend,
                                Some(&handle_suspend),
                                "system_suspend",
                            )
                            .await;
                        }
                        platform::SleepOrSessionEvent::WorkstationLock => {
                            let enabled = shared_suspend.read().await.lock_on_win_lock;
                            if enabled {
                                lock_vault_and_wipe(
                                    &shared_suspend,
                                    Some(&handle_suspend),
                                    "win_session_lock",
                                )
                                .await;
                            }
                        }
                        platform::SleepOrSessionEvent::GlobalHotkeyPressed => {
                            tray::toggle_quick_launcher(&shared_suspend, &handle_suspend).await;
                        }
                    }
                }
            });

            if let Some(window) = app.get_webview_window("main") {
                let protect = tauri::async_runtime::block_on(async {
                    shared_setup.read().await.capture_protection_enabled
                });
                if protect {
                    let _ = platform::set_capture_protection(&window, true);
                }
                let _ = window.set_focus();
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // Auth
            commands::auth::auth_status,
            commands::auth::auth_create_vault,
            commands::auth::auth_unlock,
            commands::auth::auth_verify_totp,
            commands::auth::auth_lock,
            commands::auth::auth_touch_activity,
            // Passwords
            commands::passwords::passwords_list,
            commands::passwords::passwords_get_info,
            commands::passwords::passwords_reveal,
            commands::passwords::passwords_copy,
            commands::passwords::passwords_copy_username,
            commands::passwords::passwords_save,
            commands::passwords::passwords_delete,
            commands::passwords::passwords_repair,
            commands::passwords::passwords_check_breach,
            commands::passwords::passwords_get_live_otp,
            commands::passwords::passwords_copy_otp,
            commands::passwords::passwords_set_totp,
            commands::passwords::passwords_list_history,
            commands::passwords::passwords_reveal_history,
            commands::passwords::passwords_copy_history,
            commands::passwords::passwords_restore_history,
            // Secure Notes
            commands::notes::notes_list,
            commands::notes::notes_reveal,
            commands::notes::notes_copy,
            commands::notes::notes_save,
            commands::notes::notes_delete,
            // Payment Cards, Identities/Wi-Fi & Custom Fields (Doc 30)
            commands::cards::cards_list,
            commands::cards::cards_reveal,
            commands::cards::cards_save,
            commands::cards::cards_copy_field,
            commands::cards::cards_delete,
            commands::identities::identities_list,
            commands::identities::identities_reveal,
            commands::identities::identities_save,
            commands::identities::identities_copy_field,
            commands::identities::identities_wifi_qr,
            commands::identities::identities_delete,
            commands::custom_fields::custom_fields_list,
            commands::custom_fields::custom_fields_save,
            commands::custom_fields::custom_fields_copy,
            commands::custom_fields::custom_fields_live_otp,
            // Encrypted File Locker (Doc 22) & Encrypted SSH Agent (Doc 29 Part B)
            commands::files::files_list,
            commands::files::files_import,
            commands::files::files_preview_text,
            commands::files::files_export_decrypted,
            commands::files::files_delete,
            commands::files::files_set_ssh_policy,
            commands::files::ssh_agent_status,
            commands::files::ssh_agent_set_config,
            commands::files::ssh_agent_respond_confirm,
            // Generator
            commands::generator::generator_generate,
            commands::generator::generator_score,
            commands::generator::generator_copy_raw,
            commands::generator::security_copy_secret,
            // Health
            commands::health::health_compute,
            // Backup Codes
            commands::backup_codes::backup_codes_list_platforms,
            commands::backup_codes::backup_codes_list_codes,
            commands::backup_codes::backup_codes_create_platform,
            commands::backup_codes::backup_codes_add,
            commands::backup_codes::backup_codes_toggle_used,
            commands::backup_codes::backup_codes_delete_platform,
            commands::backup_codes::backup_codes_copy,
            // Two-Factor Auth
            commands::twofa::twofa_status,
            commands::twofa::twofa_begin_enroll,
            commands::twofa::twofa_verify_enable,
            commands::twofa::twofa_disable,
            // Secure Sharing
            commands::share::share_status,
            commands::share::share_install_cloudflared,
            commands::share::share_create,
            commands::share::share_list,
            commands::share::share_revoke,
            commands::share::share_revoke_all,
            commands::share::share_extend,
            commands::share::share_regenerate_otp,
            commands::share::share_clear_history,
            commands::share::share_stop_server,
            // Export & Decrypt
            commands::export::export_vault,
            commands::export::export_decrypt_preview,
            commands::export::import_preview,
            commands::export::import_commit,
            // Cloud Sync
            commands::sync::sync_status,
            commands::sync::sync_connect_oauth,
            commands::sync::sync_disconnect,
            commands::sync::sync_upload_pqbak,
            commands::sync::sync_restore_pqbak,
            commands::sync::sync_list_files,
            commands::sync::sync_delete_file,
            commands::sync::sync_set_auto_sync,
            // Local Wi-Fi / LAN P2P QR Sync (Zero Cloud)
            commands::sync_p2p::sync_p2p_status,
            commands::sync_p2p::sync_p2p_upgrade_to_v3_sync,
            commands::sync_p2p::sync_p2p_start_session,
            commands::sync_p2p::sync_p2p_stop_session,
            // Camera-Free SPAKE2 + mDNS Sync + Synced Passkeys & Tags
            commands::sync_pake::sync_p2p_pake_status,
            commands::sync_pake::sync_p2p_start_pake_session,
            commands::sync_pake::sync_p2p_stop_pake_session,
            commands::sync_pake::sync_p2p_list_passkeys,
            commands::sync_pake::sync_p2p_delete_passkey,
            commands::sync_pake::sync_p2p_list_tags,
            commands::sync_pake::sync_p2p_upsert_tag,
            commands::sync_pake::sync_p2p_delete_tag,
            // AI Assistant & Local Gemma 3 Model Manager
            commands::ai::ai_status,
            commands::ai::ai_chat,
            commands::ai::ai_clear_chat,
            commands::ai::ai_analyze_password,
            commands::ai::ai_suggest_passwords,
            commands::ai::ai_security_audit,
            commands::ai::ai_local_catalog,
            commands::ai::ai_local_disk_space,
            commands::ai::ai_local_set_dir,
            commands::ai::ai_local_reset_default_dir,
            commands::ai::ai_local_download_model,
            commands::ai::ai_local_cancel_download,
            commands::ai::ai_local_unload_model,
            commands::ai::ai_local_delete_model,
            commands::ai::ai_local_set_compute_pref,
            commands::ai::ai_rewrite_note,
            commands::ai::ai_engine_status,
            commands::ai::ai_engine_catalog,
            commands::ai::ai_engine_set_config,
            commands::ai::ai_engine_install,
            commands::ai::ai_engine_download_model,
            commands::ai::ai_engine_cancel_install,
            commands::ai::ai_engine_unload,
            commands::ai::ai_engine_delete_engine,
            commands::ai::ai_engine_delete_model,
            commands::ai::ai_engine_uninstall_all,
            // Security Audit Log & Intruder Alert (Doc 19)
            commands::audit::audit_status,
            commands::audit::audit_list,
            commands::audit::audit_acknowledge,
            // Behavioral Protection Guard (Doc 14 + Spec 33)
            commands::behavioral::behavioral_status,
            commands::behavioral::behavioral_ingest_window,
            commands::behavioral::behavioral_verify_stepup,
            commands::behavioral::behavioral_verify_stepup_hardware,
            commands::behavioral::behavioral_stepup_hw_slots,
            commands::behavioral::behavioral_set_mode,
            commands::behavioral::behavioral_reset_profile,
            // Hardware Key & Windows Hello Quick-Unlock (Doc 23)
            commands::hardware::hw_availability,
            commands::hardware::hw_login_slots,
            commands::hardware::hw_slots_list,
            commands::hardware::hw_enroll_slot,
            commands::hardware::hw_revoke_slot,
            commands::hardware::hw_unlock,
            // Shamir Recovery Kit (Doc 24)
            commands::recovery::recovery_has_slot,
            commands::recovery::recovery_status,
            commands::recovery::recovery_generate_kit,
            commands::recovery::recovery_revoke_kit,
            commands::recovery::recovery_unlock_with_shares,
            // Homograph / Lookalike Phishing URL Detector (Doc 25)
            commands::phishing::phishing_check_url,
            // Multi-Profile Vaults (Doc 26)
            commands::profiles::profiles_list,
            commands::profiles::profiles_create,
            commands::profiles::profiles_import_existing,
            commands::profiles::profiles_switch,
            commands::profiles::profiles_rename,
            commands::profiles::profiles_delete,
            // Settings & Operations
            commands::settings::settings_get_overview,
            commands::settings::settings_set_auto_lock,
            commands::settings::settings_set_theme,
            commands::settings::settings_rotate_master_password,
            commands::settings::settings_local_backup,
            commands::settings::settings_clear_clipboard_now,
            commands::settings::settings_set_capture_protection,
            commands::settings::settings_set_lock_on_win_lock,
            commands::settings::settings_duress_status,
            commands::settings::settings_configure_duress,
            commands::settings::settings_disable_duress,
            commands::settings::settings_get_launcher_config,
            commands::settings::settings_set_launcher_config,
            // Global Quick-Launcher & Auto-Type (Doc 31)
            commands::launcher::launcher_get_context,
            commands::launcher::launcher_search,
            commands::launcher::launcher_copy_field,
            commands::launcher::launcher_auto_type,
            commands::launcher::launcher_hide,
            // Crash Reports & Diagnostics
            commands::crash::crash_reports_list,
            commands::crash::crash_report_record_frontend,
            commands::crash::crash_reports_clear,
            commands::crash::crash_reports_dir_path,
            // Signed In-App Updates (GitHub Releases + Ed25519 verify)
            commands::updater::updater_current_version,
            commands::updater::updater_check,
            commands::updater::updater_install,
            // Quantum Safe — External Post-Quantum File & Folder Vault (Spec 34)
            commands::quantum_safe::qsafe_list_registry,
            commands::quantum_safe::qsafe_free_space,
            commands::quantum_safe::qsafe_create,
            commands::quantum_safe::qsafe_open_existing,
            commands::quantum_safe::qsafe_remove_from_registry,
            commands::quantum_safe::qsafe_unlock,
            commands::quantum_safe::qsafe_lock,
            commands::quantum_safe::qsafe_lock_all,
            commands::quantum_safe::qsafe_list_entries,
            commands::quantum_safe::qsafe_cancel_transfer,
            commands::quantum_safe::qsafe_encrypt_paths,
            commands::quantum_safe::qsafe_export_entries,
            commands::quantum_safe::qsafe_preview_issue_token,
            commands::quantum_safe::qsafe_preview_revoke_token,
            commands::quantum_safe::qsafe_preview_text,
            commands::quantum_safe::qsafe_preview_hex,
            commands::quantum_safe::qsafe_create_folder,
            commands::quantum_safe::qsafe_rename_entry,
            commands::quantum_safe::qsafe_set_no_copy,
            commands::quantum_safe::qsafe_delete_entries,
            commands::quantum_safe::qsafe_verify_integrity,
            commands::quantum_safe::qsafe_update_shield,
            commands::quantum_safe::qsafe_sync_mirror,
            commands::quantum_safe::qsafe_restore_mirror,
            commands::quantum_safe::qsafe_prepare_eject,
            commands::quantum_safe::qsafe_list_tamper_events,
            commands::quantum_safe::qsafe_clear_tamper_events,
        ])
        .run(tauri::generate_context!())
        .expect("error running NullKey");
}

#[cfg(test)]
mod tests {
    use super::migrate_legacy_dir_if_needed;

    #[test]
    fn migrates_legacy_appdata_when_nullkey_vault_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("AdvancedPasswordManagerV2");
        let target = tmp.path().join("NullKey");
        std::fs::create_dir_all(legacy.join("data")).unwrap();
        std::fs::create_dir_all(legacy.join("logs")).unwrap();
        std::fs::write(legacy.join("data").join("passwords.db"), b"sqlite-bytes").unwrap();
        std::fs::write(legacy.join("logs").join("old.log"), b"ignored").unwrap();

        migrate_legacy_dir_if_needed(&legacy, &target);

        assert_eq!(
            std::fs::read(target.join("data").join("passwords.db")).unwrap(),
            b"sqlite-bytes"
        );
        assert!(!target.join("logs").join("old.log").exists());
    }

    #[test]
    fn skips_migration_when_nullkey_vault_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let legacy = tmp.path().join("AdvancedPasswordManagerV2");
        let target = tmp.path().join("NullKey");
        std::fs::create_dir_all(legacy.join("data")).unwrap();
        std::fs::create_dir_all(target.join("data")).unwrap();
        std::fs::write(legacy.join("data").join("passwords.db"), b"old-db").unwrap();
        std::fs::write(target.join("data").join("passwords.db"), b"new-db").unwrap();

        migrate_legacy_dir_if_needed(&legacy, &target);

        assert_eq!(
            std::fs::read(target.join("data").join("passwords.db")).unwrap(),
            b"new-db"
        );
    }
}
