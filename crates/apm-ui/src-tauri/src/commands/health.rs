use apm_core::health::{HealthVaultItem, VaultHealthReport, analyze_vault_health};
use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use chrono::{NaiveDateTime, Utc};
use tauri::State;
use zeroize::Zeroizing;

use crate::error::IpcResult;
use crate::state::ManagedState;

const STALE_DAYS: i64 = 90;

fn is_password_stale(updated_at: Option<&str>) -> bool {
    let Some(raw) = updated_at else {
        return false;
    };
    let Ok(dt) = NaiveDateTime::parse_from_str(raw.trim(), "%Y-%m-%d %H:%M:%S") else {
        return false;
    };
    (Utc::now().naive_utc() - dt).num_days() >= STALE_DAYS
}

#[tauri::command]
pub async fn health_compute(state: State<'_, ManagedState>) -> IpcResult<VaultHealthReport> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let session = st.require_session()?;
    let dek = session.dek();
    let summaries = list_password_summaries(&session.db, dek)?;

    let mut items = Vec::with_capacity(summaries.len());
    for s in summaries {
        if s.quarantined {
            items.push(HealthVaultItem {
                site: s.website,
                password: Zeroizing::new(String::new()),
                is_stale: is_password_stale(s.password_updated_at.as_deref()),
            });
            continue;
        }
        let pwd = match get_decrypted_password(&session.db, dek, s.id) {
            Ok(entry) => entry.password,
            Err(_) => Zeroizing::new(String::new()),
        };
        items.push(HealthVaultItem {
            site: s.website,
            password: pwd,
            is_stale: is_password_stale(s.password_updated_at.as_deref()),
        });
    }

    Ok(analyze_vault_health(&items))
}
