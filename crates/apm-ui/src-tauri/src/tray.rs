use std::sync::atomic::Ordering;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

use crate::platform;
use crate::state::{SharedState, lock_vault_and_wipe};

pub const TRAY_ICON_ID: &str = "nullkey-tray";

pub struct TrayControls {
    pub lock_item: MenuItem<tauri::Wry>,
    pub launcher_item: MenuItem<tauri::Wry>,
}

pub struct TrayRuntime(pub std::sync::Mutex<Option<TrayControls>>);

/// Build the Windows notification area tray icon + menu and register click/menu handlers.
pub fn init_system_tray(app: &tauri::App, shared: SharedState) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "tray_open", "Open NullKey", true, None::<&str>)?;
    let launcher_item = MenuItem::with_id(
        app,
        "tray_launcher",
        "Quick Launcher (Ctrl+Shift+Space)",
        true,
        None::<&str>,
    )?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let lock_item = MenuItem::with_id(app, "tray_lock", "Lock Vault", false, None::<&str>)?;
    let lock_all_item = MenuItem::with_id(
        app,
        "tray_lock_all",
        "Lock All Profiles",
        true,
        None::<&str>,
    )?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "Quit NullKey", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &open_item,
            &launcher_item,
            &sep1,
            &lock_item,
            &lock_all_item,
            &sep2,
            &quit_item,
        ],
    )?;

    app.manage(TrayRuntime(std::sync::Mutex::new(Some(TrayControls {
        lock_item: lock_item.clone(),
        launcher_item: launcher_item.clone(),
    }))));

    let mut builder = TrayIconBuilder::with_id(TRAY_ICON_ID)
        .menu(&menu)
        .tooltip("NullKey — Vault Locked")
        .show_menu_on_left_click(false);
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    let shared_menu = shared.clone();
    let shared_click = shared;
    builder
        .on_menu_event(move |app_handle, event| {
            let shared_ev = shared_menu.clone();
            let app_ev = app_handle.clone();
            match event.id().as_ref() {
                "tray_open" => show_main_window(app_handle),
                "tray_launcher" => {
                    tauri::async_runtime::spawn(async move {
                        toggle_quick_launcher(&shared_ev, &app_ev).await;
                    });
                }
                "tray_lock" | "tray_lock_all" => {
                    tauri::async_runtime::spawn(async move {
                        lock_vault_and_wipe(&shared_ev, Some(&app_ev), "tray_lock").await;
                    });
                }
                "tray_quit" => {
                    tauri::async_runtime::spawn(async move {
                        {
                            let st = shared_ev.read().await;
                            st.tray_quit_requested.store(true, Ordering::Release);
                        }
                        lock_vault_and_wipe(&shared_ev, Some(&app_ev), "app_exit").await;
                        app_ev.exit(0);
                    });
                }
                _ => {}
            }
        })
        .on_tray_icon_event(move |tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app_handle = tray.app_handle().clone();
                let _ = &shared_click;
                show_main_window(&app_handle);
            }
        })
        .build(app)?;

    Ok(())
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

/// Update tray tooltip and `Lock Vault` item enabled state to match vault lock/profile state.
pub async fn refresh_tray_visuals(shared: &SharedState, app: &AppHandle) {
    let (locked, profile_name, stepup_required, shortcut_label) = {
        let st = shared.read().await;
        let name = st
            .registry
            .find(&st.active_profile_id)
            .map(|e| e.name.clone())
            .unwrap_or_else(|| "Default".to_string());
        let stepup = st
            .behavioral
            .as_ref()
            .is_some_and(|b| b.status().stepup_active);
        let sc = st.launcher_shortcut.replace("CommandOrControl", "Ctrl");
        (st.session.is_none(), name, stepup, sc)
    };

    let tooltip = if locked {
        "NullKey — Vault Locked".to_string()
    } else if stepup_required {
        format!("NullKey — Verification Required ({profile_name})")
    } else {
        format!("NullKey — Unlocked ({profile_name})")
    };

    if let Some(tray) = app.tray_by_id(TRAY_ICON_ID) {
        let _ = tray.set_tooltip(Some(&tooltip));
    }
    if let Some(runtime) = app.try_state::<TrayRuntime>()
        && let Ok(guard) = runtime.0.lock()
        && let Some(ref ctrls) = *guard
    {
        let _ = ctrls.lock_item.set_enabled(!locked);
        let _ = ctrls
            .launcher_item
            .set_text(format!("Quick Launcher ({shortcut_label})"));
    }
}

/// Capture external foreground window BEFORE focusing `"launcher"`, then toggle launcher visibility.
pub async fn toggle_quick_launcher(shared: &SharedState, app: &AppHandle) {
    let Some(launcher) = app.get_webview_window("launcher") else {
        return;
    };

    if launcher.is_visible().unwrap_or(false) {
        hide_quick_launcher(shared, app).await;
        return;
    }

    #[cfg(windows)]
    let excluded: Vec<isize> = {
        let mut ids = Vec::new();
        if let Some(w) = app.get_webview_window("main")
            && let Ok(h) = w.hwnd()
        {
            ids.push(h.0 as isize);
        }
        if let Ok(h) = launcher.hwnd() {
            ids.push(h.0 as isize);
        }
        ids
    };
    #[cfg(not(windows))]
    let excluded: Vec<isize> = Vec::new();

    let snapshot = platform::capture_foreground_target(&excluded);
    let capture_protect = {
        let mut st = shared.write().await;
        st.launcher_target = snapshot;
        st.capture_protection_enabled
    };

    let _ = platform::set_capture_protection(&launcher, capture_protect);
    let _ = launcher.center();
    let _ = launcher.show();
    let _ = launcher.set_focus();
    let _ = app.emit_to("launcher", "launcher-opened", ());
}

pub async fn hide_quick_launcher(shared: &SharedState, app: &AppHandle) {
    {
        let mut st = shared.write().await;
        st.launcher_target = None;
    }
    let _ = app.emit_to("launcher", "launcher-clear", ());
    if let Some(launcher) = app.get_webview_window("launcher") {
        let _ = launcher.hide();
    }
}
