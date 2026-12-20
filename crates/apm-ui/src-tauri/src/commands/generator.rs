use apm_core::password_utils::{
    calculate_password_strength, generate_password, get_strength_label,
};
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::clipboard::DEFAULT_CLIPBOARD_CLEAR_SECS;
use crate::commands::passwords::CopySecretResponse;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

#[derive(Debug, Clone, Serialize)]
pub struct GeneratedPasswordView {
    pub password: String,
    pub strength: u8,
    pub label: String,
    pub entropy_bits: u32,
    pub crack_time: String,
}

fn estimate_entropy_and_crack(
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    special: bool,
) -> (u32, String) {
    let mut pool = 0usize;
    if upper {
        pool += 26;
    }
    if lower {
        pool += 26;
    }
    if digits {
        pool += 10;
    }
    if special {
        pool += 26;
    }
    if pool == 0 {
        pool = 62;
    }
    let bits = ((length as f64) * (pool as f64).log2()).round() as u32;
    let crack = if bits < 50 {
        "Minutes to hours (offline GPU)"
    } else if bits < 75 {
        "Months to years (offline)"
    } else if bits < 100 {
        "Millennia (brute-force infeasible)"
    } else {
        "Centuries+ (post-quantum margin)"
    };
    (bits, crack.to_string())
}

#[tauri::command]
pub async fn generator_generate(
    state: State<'_, ManagedState>,
    length: usize,
    include_upper: bool,
    include_lower: bool,
    include_digits: bool,
    include_special: bool,
) -> IpcResult<GeneratedPasswordView> {
    {
        let mut st = state.0.write().await;
        st.touch_activity();
    }
    let pwd = generate_password(
        length.clamp(12, 64),
        include_upper,
        include_lower,
        include_digits,
        include_special,
    )?;
    let strength = calculate_password_strength(&pwd);
    let label = get_strength_label(strength).label;
    let (entropy_bits, crack_time) = estimate_entropy_and_crack(
        pwd.chars().count(),
        include_upper,
        include_lower,
        include_digits,
        include_special,
    );
    Ok(GeneratedPasswordView {
        password: pwd.to_string(),
        strength,
        label,
        entropy_bits,
        crack_time,
    })
}

#[tauri::command]
pub async fn generator_score(password: String) -> IpcResult<GeneratedPasswordView> {
    let strength = calculate_password_strength(&password);
    let label = get_strength_label(strength).label;
    let upper = password.chars().any(|c| c.is_ascii_uppercase());
    let lower = password.chars().any(|c| c.is_ascii_lowercase());
    let digits = password.chars().any(|c| c.is_ascii_digit());
    let special = password.chars().any(|c| !c.is_alphanumeric());
    let (entropy_bits, crack_time) =
        estimate_entropy_and_crack(password.chars().count(), upper, lower, digits, special);
    Ok(GeneratedPasswordView {
        password: String::new(),
        strength,
        label,
        entropy_bits,
        crack_time,
    })
}

#[tauri::command]
pub async fn generator_copy_raw(
    app: AppHandle,
    state: State<'_, ManagedState>,
    password: String,
) -> IpcResult<CopySecretResponse> {
    let secret = zeroize::Zeroizing::new(password);
    let clipboard = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        st.clipboard.clone()
    };
    let (ttl, generation) = clipboard
        .copy_secret(
            &secret,
            "Generated password",
            DEFAULT_CLIPBOARD_CLEAR_SECS,
            Some(app),
        )
        .map_err(|e| IpcError::new("CLIPBOARD_ERROR", e))?;
    Ok(CopySecretResponse {
        copied: true,
        auto_clear_seconds: ttl,
        generation,
    })
}

/// Copy any ephemeral UI-displayed secret (decrypted export preview, decrypted vault file text,
/// Shamir recovery share, or global share link + `#fragment` / OTP) through `ClipboardManager`
/// so the 30-second countdown auto-clear and lock-time clipboard wipe apply (`BUG-019`).
#[tauri::command]
pub async fn security_copy_secret(
    app: AppHandle,
    state: State<'_, ManagedState>,
    secret: String,
    label: Option<String>,
) -> IpcResult<CopySecretResponse> {
    let secret_z = zeroize::Zeroizing::new(secret);
    let clipboard = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let _ = st.require_session()?;
        st.clipboard.clone()
    };
    let clean_label = label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Protected secret");
    let (ttl, generation) = clipboard
        .copy_secret(
            &secret_z,
            clean_label,
            DEFAULT_CLIPBOARD_CLEAR_SECS,
            Some(app),
        )
        .map_err(|e| IpcError::new("CLIPBOARD_ERROR", e))?;
    Ok(CopySecretResponse {
        copied: true,
        auto_clear_seconds: ttl,
        generation,
    })
}
