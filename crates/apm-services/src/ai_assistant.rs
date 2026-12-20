use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use apm_core::password_utils::{
    calculate_password_strength, generate_password, get_strength_label,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::breach_check::BreachChecker;
use crate::error::Result;
use crate::gateway_client::PqcGatewayClient;
use crate::local_llm::{LocalLlmService, LocalModelStatus, LocalPromptTurn};
use crate::sanitize::{prompt_is_safe, redact_sensitive, sanitize_ai_response};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordAuditEntryMetadata {
    pub website: String,
    pub length: usize,
    pub has_upper: bool,
    pub has_lower: bool,
    pub has_digit: bool,
    pub has_special: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiStatus {
    pub available: bool,
    pub configured: bool,
    pub model: String,
    pub provider: String,
    pub gateway_url: Option<String>,
    pub gateway_status: String,
    pub local_model: LocalModelStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordAnalysisReport {
    pub strength_score: u8,
    pub security_level: String,
    pub analysis: String,
    pub vulnerabilities: Vec<String>,
    pub recommendations: Vec<String>,
    pub estimated_crack_time: String,
    pub breached: bool,
    pub breach_count: u64,
    pub ai_insights: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordSuggestionItem {
    pub password: String,
    pub strength: u8,
    pub source: String,
    pub explanation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAuditReport {
    pub passwords_analyzed: usize,
    pub weak_count: usize,
    pub medium_count: usize,
    pub strong_count: usize,
    pub audit_report: String,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Clone)]
pub struct AiClearHandle {
    epoch: Arc<AtomicU64>,
    clear_pending: Arc<AtomicBool>,
}

impl AiClearHandle {
    /// Lock-free invalidation called on vault lock or profile switch (`BUG-017`).
    pub fn invalidate(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.clear_pending.store(true, Ordering::SeqCst);
    }
}

pub struct AiAssistant {
    model_name: String,
    ollama_host: Option<String>,
    ollama_model: String,
    gateway: Option<PqcGatewayClient>,
    local_llm: Arc<LocalLlmService>,
    conversation: VecDeque<ChatMessage>,
    conversation_epoch: Arc<AtomicU64>,
    clear_pending: Arc<AtomicBool>,
    http: Client,
}

impl AiAssistant {
    pub fn new(gateway: Option<PqcGatewayClient>, ollama_host: Option<String>) -> Self {
        let fallback_dir = std::env::temp_dir().join("nullkey-models");
        Self::with_local_llm(
            gateway,
            ollama_host,
            Arc::new(LocalLlmService::new(fallback_dir, None)),
        )
    }

    pub fn with_local_llm(
        gateway: Option<PqcGatewayClient>,
        ollama_host: Option<String>,
        local_llm: Arc<LocalLlmService>,
    ) -> Self {
        let model_name =
            std::env::var("AI_MODEL").unwrap_or_else(|_| "moonshotai/kimi-k2.6".into());
        let ollama_model = std::env::var("OLLAMA_MODEL").unwrap_or_else(|_| "llama3.2".into());
        let http = Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            model_name,
            ollama_host: ollama_host.map(|s| s.trim_end_matches('/').to_string()),
            ollama_model,
            gateway,
            local_llm,
            conversation: VecDeque::with_capacity(20),
            conversation_epoch: Arc::new(AtomicU64::new(0)),
            clear_pending: Arc::new(AtomicBool::new(false)),
            http,
        }
    }

    pub fn local_llm(&self) -> &Arc<LocalLlmService> {
        &self.local_llm
    }

    pub fn clear_handle(&self) -> AiClearHandle {
        AiClearHandle {
            epoch: Arc::clone(&self.conversation_epoch),
            clear_pending: Arc::clone(&self.clear_pending),
        }
    }

    pub fn clear_conversation(&mut self) {
        self.conversation_epoch.fetch_add(1, Ordering::SeqCst);
        self.clear_pending.store(false, Ordering::SeqCst);
        self.conversation.clear();
    }

    pub fn is_configured(&self) -> bool {
        self.gateway.is_some() || self.ollama_host.is_some()
    }

    async fn has_active_backend(&self) -> bool {
        self.gateway.is_some() || self.local_llm.is_ready().await || self.ollama_host.is_some()
    }

    pub async fn status(&self) -> AiStatus {
        let (gateway_online, gw_status) = if let Some(ref gw) = self.gateway {
            match gw.health().await {
                Ok(v) => {
                    let s = v
                        .get("status")
                        .and_then(|x| x.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    (s == "healthy", s)
                }
                Err(_) => (false, "unavailable".to_string()),
            }
        } else {
            (false, "not_configured".to_string())
        };

        let local_model = self.local_llm.status().await;

        let (provider, available, configured, active_model) = if self.gateway.is_some() {
            (
                "NVIDIA via Post-Quantum AI Gateway".to_string(),
                gateway_online || local_model.installed || self.ollama_host.is_some(),
                true,
                self.model_name.clone(),
            )
        } else if local_model.installed {
            (
                if local_model.loaded_in_memory {
                    "In-Process Gemma 3 (Pure Rust · RAM Loaded)".to_string()
                } else {
                    "In-Process Gemma 3 (Pure Rust · Ready)".to_string()
                },
                true,
                true,
                local_model.selected_model_name.clone(),
            )
        } else if self.ollama_host.is_some() {
            (
                "Local Ollama".to_string(),
                true,
                true,
                self.ollama_model.clone(),
            )
        } else {
            (
                "Offline Deterministic Assistant".to_string(),
                false,
                false,
                "Built-in Local Heuristics (No LLM Downloaded)".to_string(),
            )
        };

        AiStatus {
            available,
            configured,
            model: active_model,
            provider,
            gateway_url: self.gateway.as_ref().map(|g| g.gateway_url().to_string()),
            gateway_status: gw_status,
            local_model,
        }
    }

    pub async fn chat(&mut self, user_message: &str) -> Result<Option<String>> {
        let trimmed = user_message.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if !prompt_is_safe(trimmed) {
            tracing::warn!(len = trimmed.len(), "Blocked unsafe AI prompt");
            return Ok(Some(
                "Your message was blocked by the prompt security filter. Please remove sensitive instructions."
                    .to_string(),
            ));
        }

        if self.clear_pending.swap(false, Ordering::SeqCst) {
            self.conversation.clear();
        }
        let start_epoch = self.conversation_epoch.load(Ordering::SeqCst);

        let history: Vec<ChatMessage> = self.conversation.iter().cloned().collect();
        let payload = json!({
            "message": trimmed,
            "history": history,
        });

        let raw_opt = self.call_backend("chat", &payload).await;
        if self.conversation_epoch.load(Ordering::SeqCst) != start_epoch
            || self.clear_pending.load(Ordering::SeqCst)
        {
            self.clear_pending.store(false, Ordering::SeqCst);
            self.conversation.clear();
            return Ok(None);
        }
        if let Some(raw) = raw_opt {
            let safe = strip_markdown_noise(&sanitize_ai_response(&raw));
            self.push_history("user", trimmed);
            self.push_history("assistant", &safe);
            if std::env::var("AI_CHAT_LOGGING").is_ok_and(|v| v == "1") {
                tracing::info!(
                    prompt = %redact_sensitive(trimmed),
                    reply = %redact_sensitive(&safe),
                    "AI chat exchange"
                );
            }
            return Ok(Some(safe));
        }

        Ok(Some(
            "AI backend is not configured or unreachable. Start apm-gateway or Ollama, or use local offline analysis tools."
                .to_string(),
        ))
    }

    pub async fn explain_public_domain_risk(&self, prompt: &str) -> Result<Option<String>> {
        if !prompt_is_safe(prompt) {
            return Ok(None);
        }
        if !self.has_active_backend().await {
            return Ok(None);
        }
        let payload = json!({
            "message": prompt,
            "history": [],
        });
        let raw_opt = self.call_backend("chat", &payload).await;
        Ok(raw_opt
            .map(|s| strip_markdown_noise(&sanitize_ai_response(&s)))
            .filter(|s| !s.is_empty()))
    }

    pub async fn analyze_password_strength(
        &self,
        password: &str,
        breach_checker: Option<&BreachChecker>,
    ) -> PasswordAnalysisReport {
        let strength = calculate_password_strength(password);
        let label = get_strength_label(strength);

        let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
        let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
        let has_digit = password.chars().any(|c| c.is_ascii_digit());
        let has_symbol = password.chars().any(|c| !c.is_alphanumeric());

        let metadata = json!({
            "length": password.chars().count(),
            "has_uppercase": has_upper,
            "has_lowercase": has_lower,
            "has_digits": has_digit,
            "has_symbols": has_symbol,
            "strength": strength,
        });

        let ai_insights = if self.has_active_backend().await {
            self.call_backend(
                "analyze_password",
                &json!({ "password_metadata": metadata }),
            )
            .await
            .map(|r| strip_markdown_noise(&sanitize_ai_response(&r)))
            .filter(|s| {
                let wc = s.split_whitespace().count();
                (5..=80).contains(&wc)
            })
        } else {
            None
        };

        let (breached, breach_count) = match breach_checker {
            Some(c) => {
                let res = c.check_password(password).await;
                (res.breached, res.count)
            }
            None => (false, 0),
        };

        let mut vulnerabilities = Vec::new();
        if breached {
            vulnerabilities.push(format!(
                "Password appears in {breach_count} known data breaches!"
            ));
        }
        if password.chars().count() < 12 {
            vulnerabilities.push("Password is shorter than 12 characters".into());
        }
        if !has_upper {
            vulnerabilities.push("Missing uppercase letters".into());
        }
        if !has_lower {
            vulnerabilities.push("Missing lowercase letters".into());
        }
        if !has_digit {
            vulnerabilities.push("Missing digits".into());
        }
        if !has_symbol {
            vulnerabilities.push("Missing symbols".into());
        }

        let mut recommendations = Vec::new();
        if breached {
            recommendations.push("Immediately replace this password — exposed in breaches".into());
        }
        if password.chars().count() < 16 {
            recommendations.push("Use 16+ characters for critical accounts".into());
        }
        if recommendations.is_empty() {
            recommendations
                .push("Keep this password unique and never reuse it across sites".into());
        }

        let analysis = ai_insights.clone().unwrap_or_else(|| {
            format!(
                "Local analysis: rated {} ({}/100). Length={}, upper={}, lower={}, digits={}, symbols={}.",
                label.label,
                strength,
                password.chars().count(),
                has_upper,
                has_lower,
                has_digit,
                has_symbol
            )
        });

        let crack_time = if strength < 40 {
            "Short / weak against offline cracking".into()
        } else if strength < 70 {
            "Moderate; lengthen to 16+ characters".into()
        } else {
            "Strong if unique and CSPRNG-generated".into()
        };

        PasswordAnalysisReport {
            strength_score: strength,
            security_level: label.label.to_string(),
            analysis,
            vulnerabilities,
            recommendations,
            estimated_crack_time: crack_time,
            breached,
            breach_count,
            ai_insights,
        }
    }

    pub async fn suggest_secure_password(
        &self,
        context: &str,
        length: usize,
    ) -> Result<Vec<PasswordSuggestionItem>> {
        let len = length.clamp(12, 64);
        let local_pwd = generate_password(len, true, true, true, true)?;
        let mut suggestions = vec![PasswordSuggestionItem {
            strength: calculate_password_strength(&local_pwd),
            password: local_pwd.to_string(),
            source: "local_csprng".into(),
            explanation: Some("Generated offline using OS CSPRNG".into()),
        }];

        if self.has_active_backend().await
            && (context.is_empty() || prompt_is_safe(context))
            && let Some(resp) = self
                .call_backend(
                    "suggest_password",
                    &json!({ "context": context, "length": len }),
                )
                .await
        {
            let source = if self.gateway.is_some() {
                "gateway_ai"
            } else if self.local_llm.is_ready().await {
                "local_gemma3"
            } else {
                "ollama_ai"
            };
            for line in resp
                .lines()
                .map(str::trim)
                .filter(|l| is_valid_password_candidate(l))
            {
                if suggestions.len() >= 3 {
                    break;
                }
                suggestions.push(PasswordSuggestionItem {
                    strength: calculate_password_strength(line),
                    password: line.to_string(),
                    source: source.into(),
                    explanation: Some("AI suggestion".into()),
                });
            }
        }
        Ok(suggestions)
    }

    pub async fn security_audit(
        &self,
        entries: &[PasswordAuditEntryMetadata],
    ) -> SecurityAuditReport {
        let mut weak_count = 0usize;
        let mut medium_count = 0usize;
        let mut strong_count = 0usize;
        for e in entries {
            let s = apm_core::password_utils::calculate_strength_from_metadata(
                e.length,
                e.has_upper,
                e.has_lower,
                e.has_digit,
                e.has_special,
            );
            if s < 40 {
                weak_count += 1;
            } else if s < 70 {
                medium_count += 1;
            } else {
                strong_count += 1;
            }
        }

        let ai_report = if self.has_active_backend().await {
            self.call_backend(
                "security_audit",
                &json!({
                    "total": entries.len(),
                    "weak_count": weak_count,
                    "medium_count": medium_count,
                    "strong_count": strong_count,
                }),
            )
            .await
            .map(|s| strip_markdown_noise(&sanitize_ai_response(&s)))
            .filter(|s| !s.is_empty())
        } else {
            None
        };

        let audit_report = ai_report.unwrap_or_else(|| {
            format!(
                "Security Audit Summary:\n- Total: {}\n- Weak: {weak_count}\n- Medium: {medium_count}\n- Strong: {strong_count}\nPriority: replace weak and reused passwords first.",
                entries.len()
            )
        });

        SecurityAuditReport {
            passwords_analyzed: entries.len(),
            weak_count,
            medium_count,
            strong_count,
            audit_report,
            recommendations: vec![
                "Replace passwords shorter than 12 characters first".into(),
                "Use unique CSPRNG passwords for every account".into(),
                "Enable TOTP 2FA on critical accounts".into(),
            ],
        }
    }

    async fn call_backend(&self, operation: &str, payload: &Value) -> Option<String> {
        if let Some(ref gw) = self.gateway {
            match gw.send_v3(operation, payload).await {
                Ok(val) => {
                    if let Some(text) = val.get("result").and_then(|v| v.as_str()) {
                        return Some(text.to_string());
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "PQC gateway call failed; trying local fallbacks");
                }
            }
        }

        if let Some(local_reply) = self.call_local_llm(operation, payload).await {
            return Some(local_reply);
        }

        self.call_ollama(operation, payload).await
    }

    async fn call_local_llm(&self, operation: &str, payload: &Value) -> Option<String> {
        if !self.local_llm.is_ready().await {
            return None;
        }
        let prompt = build_local_operation_prompt(operation, payload)?;
        let history: Vec<LocalPromptTurn> = if operation == "chat" {
            self.conversation
                .iter()
                .map(|m| LocalPromptTurn {
                    role: m.role.clone(),
                    content: m.content.clone(),
                })
                .collect()
        } else {
            Vec::new()
        };
        let system = "You are NullKey's built-in offline security assistant. NullKey protects passwords, secure notes, and 2FA backup codes with ML-KEM-1024, XChaCha20-Poly1305, Argon2id Master Password, and TOTP 2FA (never claim fingerprint/biometric features that do not exist). Reply in the user's language (English or Hinglish) cleanly and conversationally. IMPORTANT: Never use Markdown symbols like **, *, ##, dashes for bullets, or backticks. Write clear plain sentences or simple 1. 2. 3. numbered points. Never ask for raw passwords or keys.";
        match self
            .local_llm
            .generate_chat(system, &history, &prompt, 220)
            .await
        {
            Ok(reply) if !reply.is_empty() => Some(reply),
            Ok(_) => None,
            Err(err) => {
                tracing::warn!(error = %err, "Local Gemma 3 inference failed");
                None
            }
        }
    }

    async fn call_ollama(&self, operation: &str, payload: &Value) -> Option<String> {
        let host = self.ollama_host.as_deref()?;
        let prompt = build_local_operation_prompt(operation, payload)?;
        if !prompt_is_safe(&prompt) {
            return None;
        }
        let redacted_prompt = redact_sensitive(&prompt);

        let resp = self
            .http
            .post(format!("{host}/api/chat"))
            .json(&json!({
                "model": self.ollama_model,
                "messages": [{ "role": "user", "content": redacted_prompt }],
                "stream": false,
            }))
            .send()
            .await
            .ok()?;

        if !resp.status().is_success() {
            return None;
        }
        let body: Value = resp.json().await.ok()?;
        body.get("message")
            .and_then(|m| m.get("content"))
            .and_then(|c| c.as_str())
            .map(ToString::to_string)
    }

    fn push_history(&mut self, role: &str, content: &str) {
        if self.conversation.len() >= 20 {
            self.conversation.pop_front();
        }
        self.conversation.push_back(ChatMessage {
            role: role.to_string(),
            content: content.to_string(),
        });
    }
}

fn is_valid_password_candidate(line: &str) -> bool {
    let len = line.chars().count();
    if !(12..=64).contains(&len) || line.chars().any(char::is_whitespace) {
        return false;
    }
    let classes = [
        line.chars().any(|c| c.is_ascii_uppercase()),
        line.chars().any(|c| c.is_ascii_lowercase()),
        line.chars().any(|c| c.is_ascii_digit()),
        line.chars().any(|c| !c.is_alphanumeric()),
    ]
    .into_iter()
    .filter(|&b| b)
    .count();
    classes >= 3 && calculate_password_strength(line) >= 60
}

fn build_local_operation_prompt(operation: &str, payload: &Value) -> Option<String> {
    match operation {
        "chat" => Some(
            payload
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ),
        "analyze_password" => Some(format!(
            "Analyze this password metadata cleanly in 2 sentences without asking for secrets: {}",
            payload
                .get("password_metadata")
                .cloned()
                .unwrap_or(json!({}))
        )),
        "suggest_password" => Some(format!(
            "Suggest 2 strong random passwords of length {}. Return only passwords, one per line.",
            payload.get("length").and_then(|v| v.as_u64()).unwrap_or(16)
        )),
        "security_audit" => Some(format!(
            "Audit summary: total={}, weak={}, medium={}, strong={}. Give 3 short priorities.",
            payload.get("total").and_then(|v| v.as_u64()).unwrap_or(0),
            payload
                .get("weak_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            payload
                .get("medium_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            payload
                .get("strong_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        )),
        _ => None,
    }
}

/// Strips raw Markdown formatting markers (`**`, `__`, `` ` ``, headings `#`, leading `* ` / `- `)
/// so LLM replies look clean and readable without raw symbol clutter.
pub fn strip_markdown_noise(text: &str) -> String {
    let mut lines_out = Vec::new();
    for raw_line in text.lines() {
        let mut line = raw_line.trim().to_string();
        if line.is_empty() {
            lines_out.push(String::new());
            continue;
        }
        // Strip leading ATX headings like "### Title"
        while line.starts_with('#') {
            line = line.trim_start_matches('#').trim_start().to_string();
        }
        // Convert leading "* " or "- " markdown bullet into clean spaced text / dot
        if let Some(rest) = line.strip_prefix("* ").or_else(|| line.strip_prefix("- ")) {
            line = format!("• {}", rest.trim_start());
        } else if let Some(rest) = line.strip_prefix("*").filter(|r| !r.starts_with('*')) {
            line = rest.trim_start().to_string();
        }
        // Remove bold/italic/code delimiters without losing enclosed text
        let cleaned = line
            .replace("**", "")
            .replace("__", "")
            .replace('`', "")
            .replace(" - ", " — ");
        lines_out.push(cleaned.trim().to_string());
    }
    lines_out.join("\n").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::strip_markdown_noise;

    #[test]
    fn strip_markdown_noise_removes_asterisks_backticks_and_dash_bullets() {
        let messy = "**Password:** `[Your_Unique_Password]` - keep private\n* **Strong Password:** Use 16+ chars\n- Enable TOTP 2FA";
        let clean = strip_markdown_noise(messy);
        assert!(!clean.contains("**"));
        assert!(!clean.contains('`'));
        assert!(!clean.contains("* "));
        assert!(!clean.contains("- "));
        assert!(clean.contains("Password: [Your_Unique_Password] — keep private"));
        assert!(clean.contains("• Strong Password: Use 16+ chars"));
        assert!(clean.contains("• Enable TOTP 2FA"));
    }
}
