use std::sync::Arc;

use apm_core::passwords::list_password_summaries;
use apm_services::phishing_guard::{DomainRiskReport, RiskSeverity, analyze_domain_or_url};
use tauri::State;

use crate::error::IpcResult;
use crate::state::ManagedState;

#[tauri::command]
pub async fn phishing_check_url(
    state: State<'_, ManagedState>,
    input: String,
    include_ai: Option<bool>,
) -> IpcResult<DomainRiskReport> {
    let (is_unlocked, saved_hosts, ai_arc) = {
        let st = state.0.read().await;
        if let Ok(session) = st.require_session() {
            let saved = list_password_summaries(&session.db, session.dek())
                .map(|rows| rows.into_iter().map(|r| r.website).collect())
                .unwrap_or_default();
            (true, saved, Arc::clone(&st.ai))
        } else {
            (false, Vec::new(), Arc::clone(&st.ai))
        }
    };

    let mut report = analyze_domain_or_url(&input, &saved_hosts);

    // Only invoke AI / LLM inference when an unlocked vault session exists (`BUG-073`).
    if include_ai.unwrap_or(false)
        && is_unlocked
        && report.overall_severity >= RiskSeverity::Info
        && !report.normalized_host.is_empty()
    {
        let summary_flags: Vec<String> = report
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.code, f.message))
            .collect();
        let prompt = format!(
            "Explain in 2 short plain sentences (no markdown symbols) why the domain '{}' triggered these deterministic phishing detector checks: {}. Similar reference domain: {}. Never invent passwords.",
            report.normalized_host,
            summary_flags.join("; "),
            report.similar_to.as_deref().unwrap_or("none")
        );
        let ai_guard = ai_arc.lock().await;
        if let Ok(Some(explanation)) = ai_guard.explain_public_domain_risk(&prompt).await {
            report.ai_explanation = Some(explanation);
        }
    }

    Ok(report)
}
