use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use apm_core::password_utils::{
    calculate_password_strength, generate_password, get_strength_label,
};
use apm_crypto::memlock::random_bytes;
use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::LazyLock;

use crate::breach_check::BreachChecker;
use crate::error::Result;
use crate::gateway_client::PqcGatewayClient;
use crate::llama_engine::{LlamaEngineService, LlamaEngineStatus};
use crate::local_llm::{LocalLlmService, LocalModelStatus, LocalPromptTurn};
use crate::sanitize::{
    is_degenerate_ai_output, prompt_is_safe, redact_sensitive, sanitize_ai_response_preserve_lines,
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum NoteRewriteStyle {
    #[default]
    Improve,
    Structured,
    Concise,
    FixGrammar,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteRewriteResult {
    pub polished_content: String,
    pub style: NoteRewriteStyle,
    pub source: String,
    pub privacy_note: String,
}

const NULLKEY_SYSTEM_PROMPT: &str = "You are NullKey AI, a focused cybersecurity and password-management specialist built into the NullKey desktop vault. NullKey protects Passwords, Payment Cards, Identities & Wi-Fi, Secure Notes, 2FA Backup Codes, TOTP codes, File Locker, and external Quantum Safe folders using ML-KEM-1024 + X25519, ML-DSA-65 + Ed25519, XChaCha20-Poly1305, and Argon2id Master Password. NullKey also supports Windows Hello & FIDO2 quick-unlock, Behavioral Biometrics v2, Duress Decoy Vault, Shamir M-of-N recovery, Win+V Clipboard Shield, Quick Launcher (Ctrl+Shift+Space) with opt-in Auto-Type, Encrypted SSH Agent, apm-cli run secret injection, WASM Secure Share, and signed auto-updates. ONLY answer cybersecurity, privacy, encryption, password hygiene, and NullKey questions. Reply cleanly in the user's language (English or Hinglish) with clear plain sentences or simple numbered steps (1. 2. 3.). Do NOT repeat bullet dots, do NOT invent passwords yourself, and never ask for raw passwords, private keys, or seed phrases.";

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
    pub llama_engine: LlamaEngineStatus,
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
    llama_engine: Arc<LlamaEngineService>,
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
        let fallback_llama = std::env::temp_dir().join("nullkey-llama");
        Self::with_backends(
            gateway,
            ollama_host,
            local_llm,
            Arc::new(LlamaEngineService::new(fallback_llama, None)),
        )
    }

    pub fn with_backends(
        gateway: Option<PqcGatewayClient>,
        ollama_host: Option<String>,
        local_llm: Arc<LocalLlmService>,
        llama_engine: Arc<LlamaEngineService>,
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
            llama_engine,
            conversation: VecDeque::with_capacity(20),
            conversation_epoch: Arc::new(AtomicU64::new(0)),
            clear_pending: Arc::new(AtomicBool::new(false)),
            http,
        }
    }

    pub fn local_llm(&self) -> &Arc<LocalLlmService> {
        &self.local_llm
    }

    pub fn llama_engine(&self) -> &Arc<LlamaEngineService> {
        &self.llama_engine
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
        self.gateway.is_some()
            || self.llama_engine.is_ready().await
            || self.local_llm.is_ready().await
            || self.ollama_host.is_some()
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
        let llama_engine = self.llama_engine.status().await;

        let (provider, available, configured, active_model) = if self.gateway.is_some() {
            (
                "NVIDIA via Post-Quantum AI Gateway".to_string(),
                gateway_online
                    || (llama_engine.engine_installed && llama_engine.selected_model_installed)
                    || local_model.installed
                    || self.ollama_host.is_some(),
                true,
                self.model_name.clone(),
            )
        } else if llama_engine.engine_installed && llama_engine.selected_model_installed {
            let backend_lbl = llama_engine
                .installed_backend
                .map(|b| b.as_str().to_uppercase())
                .unwrap_or_else(|| "VULKAN".into());
            (
                if llama_engine.running {
                    format!("Native llama.cpp ({backend_lbl} · Active)")
                } else {
                    format!("Native llama.cpp ({backend_lbl} · Ready)")
                },
                true,
                true,
                llama_engine.selected_model_name.clone(),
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
                "Built-in CSPRNG & Security Knowledge".to_string(),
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
            llama_engine,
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

        if let Some(local_gen) = try_handle_password_generation_chat(trimmed)? {
            self.push_history("user", trimmed);
            self.push_history(
                "assistant",
                "Generated CSPRNG password locally (not stored in LLM context).",
            );
            return Ok(Some(local_gen));
        }

        if let Some(greeting_reply) = try_handle_greeting_or_help(trimmed) {
            self.push_history("user", trimmed);
            self.push_history("assistant", &greeting_reply);
            return Ok(Some(greeting_reply));
        }

        if !is_security_domain_prompt(trimmed) {
            let refusal = "I am NullKey's dedicated Security & Password Assistant. I only answer questions about passwords, 2FA/TOTP, encryption, phishing, privacy, backups, Secure Notes polishing, and NullKey features. Try asking something like: 'Generate a 22-character password' or 'How do I protect my SSH keys?'";
            return Ok(Some(refusal.to_string()));
        }

        let redacted_history: Vec<ChatMessage> = self
            .conversation
            .iter()
            .map(|m| ChatMessage {
                role: m.role.clone(),
                content: redact_sensitive(&m.content),
            })
            .collect();
        let payload = json!({
            "message": redact_sensitive(trimmed),
            "history": redacted_history,
        });

        let raw_opt = self.call_backend("chat", &payload).await;
        if self.conversation_epoch.load(Ordering::SeqCst) != start_epoch
            || self.clear_pending.load(Ordering::SeqCst)
        {
            self.clear_pending.store(false, Ordering::SeqCst);
            self.conversation.clear();
            return Ok(None);
        }
        let reply = match raw_opt {
            Some(raw) if !is_degenerate_ai_output(&raw) => {
                let cleaned =
                    strip_markdown_noise(&sanitize_ai_response_preserve_lines(&raw, 1_800));
                if cleaned.is_empty() || is_degenerate_ai_output(&cleaned) {
                    fallback_security_answer(trimmed)
                } else {
                    cleaned
                }
            }
            _ => fallback_security_answer(trimmed),
        };

        self.push_history("user", trimmed);
        self.push_history("assistant", &reply);
        if std::env::var("AI_CHAT_LOGGING").is_ok_and(|v| v == "1") {
            tracing::info!(
                prompt = %redact_sensitive(trimmed),
                reply = %redact_sensitive(&reply),
                "AI chat exchange"
            );
        }
        Ok(Some(reply))
    }

    /// Rewrites / polishes a Secure Note cleanly using AI (when healthy) with a reliable,
    /// non-destructive offline formatter fallback. Original note is never modified automatically.
    pub async fn rewrite_note(
        &self,
        title: &str,
        content: &str,
        style: NoteRewriteStyle,
    ) -> Result<NoteRewriteResult> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Ok(NoteRewriteResult {
                polished_content: String::new(),
                style,
                source: "offline_formatter".into(),
                privacy_note: "Note was empty; nothing changed.".into(),
            });
        }

        // Preserve exact sensitivity safety: if note holds raw secrets/keys/high-entropy tokens,
        // use deterministic local formatting rather than risking LLM mutation or redaction corruption.
        let has_secret_tokens = note_contains_sensitive_tokens(trimmed);
        let style_instruction = match style {
            NoteRewriteStyle::Improve => {
                "Rewrite this note clearly with clean grammar, readable flow, and professional tone while keeping every fact, number, URL, and date exact."
            }
            NoteRewriteStyle::Structured => {
                "Organize this note into clean structured sections with short numbered or plain bullet points, keeping every fact, number, URL, and date exact."
            }
            NoteRewriteStyle::Concise => {
                "Make this note shorter and more concise without losing any important fact, number, URL, or action item."
            }
            NoteRewriteStyle::FixGrammar => {
                "Fix spelling, punctuation, capitalization, and spacing only. Do not remove or invent details."
            }
        };

        let mut source = "offline_formatter".to_string();
        let mut privacy_note = if has_secret_tokens {
            "Detected secret-like tokens or keys — polished strictly with NullKey's lossless local formatter so no secret value is modified or exposed to the LLM.".to_string()
        } else {
            "Polished locally inside NullKey. Review the preview before applying.".to_string()
        };

        let polished = if !has_secret_tokens && self.has_active_backend().await {
            let prompt = format!(
                "{style_instruction}\nReturn ONLY the polished note body (no intro, no markdown ** or ##).\n\nTitle: {title}\nNote:\n{trimmed}"
            );
            let llm_reply = self
                .call_backend(
                    "rewrite_note",
                    &json!({
                        "title": title,
                        "content": trimmed,
                        "style": style,
                        "prompt": prompt,
                    }),
                )
                .await;

            if let Some(raw) = llm_reply {
                let cleaned =
                    strip_markdown_noise(&sanitize_ai_response_preserve_lines(&raw, 4_000));
                if !cleaned.is_empty()
                    && !is_degenerate_ai_output(&cleaned)
                    && note_preserves_key_length(trimmed, &cleaned, style)
                {
                    source = if self.gateway.is_some() {
                        "gateway_ai".into()
                    } else if self.llama_engine.is_ready().await {
                        "llama_cpp_gpu".into()
                    } else if self.local_llm.is_ready().await {
                        "local_gemma3".into()
                    } else {
                        "ollama_ai".into()
                    };
                    privacy_note = format!(
                        "Polished via {source}. Review every detail carefully before applying."
                    );
                    cleaned
                } else {
                    deterministic_polish_note(title, trimmed, style)
                }
            } else {
                deterministic_polish_note(title, trimmed, style)
            }
        } else {
            deterministic_polish_note(title, trimmed, style)
        };

        Ok(NoteRewriteResult {
            polished_content: polished,
            style,
            source,
            privacy_note,
        })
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
            .map(|s| strip_markdown_noise(&sanitize_ai_response_preserve_lines(&s, 800)))
            .filter(|s| !s.is_empty() && !is_degenerate_ai_output(s)))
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
            .map(|r| strip_markdown_noise(&sanitize_ai_response_preserve_lines(&r, 600)))
            .filter(|s| {
                let wc = s.split_whitespace().count();
                (5..=100).contains(&wc) && !is_degenerate_ai_output(s)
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
        let mut suggestions = Vec::with_capacity(4);

        // Always generate cryptographic passwords via OS CSPRNG — never ask a small LLM to invent secrets.
        let p1 = generate_password(len, true, true, true, true)?;
        let e1 = estimate_entropy_bits(&p1, true, true, true, true);
        suggestions.push(PasswordSuggestionItem {
            strength: calculate_password_strength(&p1),
            password: p1.to_string(),
            source: "local_csprng".into(),
            explanation: Some(format!(
                "Random mixed-class password (~{e1:.0} bits entropy, OS CSPRNG)"
            )),
        });

        let p2 = generate_password_custom(len, true, true, true, Some("@#$%&!_-"))?;
        let e2 = estimate_entropy_bits(&p2, true, true, true, true);
        suggestions.push(PasswordSuggestionItem {
            strength: calculate_password_strength(&p2),
            password: p2.to_string(),
            source: "local_csprng_safe_symbols".into(),
            explanation: Some(format!(
                "Strict-site compatible symbols @#$%&!_- (~{e2:.0} bits entropy)"
            )),
        });

        let phrase = generate_passphrase(if len >= 24 { 5 } else { 4 })?;
        suggestions.push(PasswordSuggestionItem {
            strength: calculate_password_strength(&phrase),
            password: phrase,
            source: "local_csprng_passphrase".into(),
            explanation: Some(if context.trim().is_empty() {
                "Memorable Diceware-style passphrase (OS CSPRNG)".into()
            } else {
                format!("Memorable passphrase for {} (OS CSPRNG)", context.trim())
            }),
        });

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
            .map(|s| strip_markdown_noise(&sanitize_ai_response_preserve_lines(&s, 1_200)))
            .filter(|s| !s.is_empty() && !is_degenerate_ai_output(s))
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

        if let Some(llama_reply) = self.call_llama_engine(operation, payload).await {
            return Some(llama_reply);
        }

        if let Some(local_reply) = self.call_local_llm(operation, payload).await {
            return Some(local_reply);
        }

        self.call_ollama(operation, payload).await
    }

    async fn call_llama_engine(&self, operation: &str, payload: &Value) -> Option<String> {
        if !self.llama_engine.is_ready().await {
            return None;
        }
        let prompt = build_local_operation_prompt(operation, payload)?;
        let history: Vec<(String, String)> = if operation == "chat" {
            self.conversation
                .iter()
                .map(|m| (m.role.clone(), m.content.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let max_tokens = if operation == "rewrite_note" {
            480
        } else {
            340
        };
        match self
            .llama_engine
            .generate_chat(NULLKEY_SYSTEM_PROMPT, &history, &prompt, max_tokens)
            .await
        {
            Ok(reply) if !reply.is_empty() => Some(reply),
            Ok(_) => None,
            Err(err) => {
                tracing::warn!(error = %err, "llama.cpp GPU engine failed; trying fallback");
                None
            }
        }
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
        let max_tokens = if operation == "rewrite_note" {
            360
        } else {
            260
        };
        match self
            .local_llm
            .generate_chat(NULLKEY_SYSTEM_PROMPT, &history, &prompt, max_tokens)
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

fn build_local_operation_prompt(operation: &str, payload: &Value) -> Option<String> {
    match operation {
        "chat" => Some(
            payload
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ),
        "rewrite_note" => Some(
            payload
                .get("prompt")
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
        "security_audit" => Some(format!(
            "Audit summary: total={}, weak={}, medium={}, strong={}. Give 3 short numbered security priorities.",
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

// ---------- CSPRNG Password Intent Router & Accurate Security Knowledge ----------

static RANGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(\d{1,2})\s*(?:–|-|—|to|se)\s*(\d{1,2})\b").unwrap());
static SINGLE_LEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(\d{1,2})\s*(?:chars?|characters?|digits?|akshar|len|length)\b").unwrap()
});
static COUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:generate|give|create|make|suggest|de|banao)\s+(?:me\s+)?([1-5])\s+(?:strong\s+|secure\s+|random\s+)?(?:passwords?|passphrases?)\b").unwrap()
});
static PAREN_SYMBOLS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:characters?|symbols?|special)\s*\(([^)]{1,40})\)").unwrap());

const PASSPHRASE_WORDS: &[&str] = &[
    "anchor", "cobalt", "cipher", "delta", "ember", "falcon", "granite", "harbor", "ivory",
    "jasper", "kernel", "lantern", "marble", "nebula", "obsidian", "prism", "quartz", "raven",
    "saturn", "timber", "umbra", "vector", "willow", "zenith", "aurora", "beacon", "compass",
    "drift", "epoch", "fjord", "glacier", "horizon", "island", "jungle", "kinetic", "lunar",
    "matrix", "nomad", "orbit", "pillar", "quantum", "ridge", "signal", "tundra", "uplift",
    "voyage", "whisper", "yonder", "zephyr", "atlas", "bridge", "canyon", "dagger", "emerald",
    "forest", "gravity", "helmet", "indigo", "jigsaw", "kettle", "legend", "meteor", "nectar",
    "onyx",
];

fn random_idx(bound: usize) -> Result<usize> {
    let b = bound as u64;
    let limit = u64::MAX - (u64::MAX % b);
    loop {
        let val = u64::from_le_bytes(random_bytes::<8>()?);
        if val < limit {
            return Ok((val % b) as usize);
        }
    }
}

fn generate_password_custom(
    length: usize,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    custom_symbols: Option<&str>,
) -> Result<String> {
    let upper = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let lower = b"abcdefghijklmnopqrstuvwxyz";
    let digits = b"0123456789";
    let default_syms = b"!@#$%&*_-+=?";

    let sym_bytes: Vec<u8> = match custom_symbols {
        Some(s) => {
            let filtered: Vec<u8> = s
                .bytes()
                .filter(|b| b.is_ascii_punctuation() && *b != b',' && *b != b' ' && *b != b'\\')
                .collect();
            if filtered.is_empty() {
                default_syms.to_vec()
            } else {
                filtered
            }
        }
        None => Vec::new(),
    };

    let mut groups: Vec<&[u8]> = Vec::new();
    let mut alphabet = Vec::new();
    if use_upper {
        groups.push(upper);
        alphabet.extend_from_slice(upper);
    }
    if use_lower {
        groups.push(lower);
        alphabet.extend_from_slice(lower);
    }
    if use_digits {
        groups.push(digits);
        alphabet.extend_from_slice(digits);
    }
    if !sym_bytes.is_empty() {
        groups.push(&sym_bytes);
        alphabet.extend_from_slice(&sym_bytes);
    }
    if alphabet.is_empty() {
        groups = vec![upper, lower, digits, default_syms];
        alphabet.extend_from_slice(upper);
        alphabet.extend_from_slice(lower);
        alphabet.extend_from_slice(digits);
        alphabet.extend_from_slice(default_syms);
    }

    let target = length.clamp(12, 64);
    let min_each = if target >= 20 { 3 } else { 2 };
    let mut out = Vec::with_capacity(target);
    for g in &groups {
        for _ in 0..min_each {
            if out.len() < target {
                out.push(g[random_idx(g.len())?]);
            }
        }
    }
    while out.len() < target {
        out.push(alphabet[random_idx(alphabet.len())?]);
    }
    // Fisher-Yates shuffle with OS CSPRNG
    for i in (1..out.len()).rev() {
        let j = random_idx(i + 1)?;
        out.swap(i, j);
    }
    Ok(String::from_utf8(out).unwrap_or_default())
}

fn generate_passphrase(words: usize) -> Result<String> {
    let n = words.clamp(4, 8);
    let mut parts = Vec::with_capacity(n);
    for _ in 0..n {
        let w = PASSPHRASE_WORDS[random_idx(PASSPHRASE_WORDS.len())?];
        let mut chars = w.chars();
        let cap = match chars.next() {
            Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
            None => String::new(),
        };
        parts.push(cap);
    }
    let digit = random_idx(90)? + 10;
    let sym = ["#", "!", "@", "%", "&", "$"][random_idx(6)?];
    Ok(format!("{}{sym}{digit}", parts.join("-")))
}

fn estimate_entropy_bits(
    pwd: &str,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_sym: bool,
) -> f64 {
    let mut pool = 0usize;
    if use_upper {
        pool += 26;
    }
    if use_lower {
        pool += 26;
    }
    if use_digits {
        pool += 10;
    }
    if use_sym {
        pool += 12;
    }
    let len = pwd.chars().count();
    if pool <= 1 || len == 0 {
        return 0.0;
    }
    (len as f64) * (pool as f64).log2()
}

fn format_crack_estimate(entropy_bits: f64) -> &'static str {
    if entropy_bits >= 110.0 {
        "Virtually uncrackable (trillions of years against offline GPU rigs)"
    } else if entropy_bits >= 80.0 {
        "Centuries to millions of years (quantum-resistant margin)"
    } else if entropy_bits >= 60.0 {
        "Years against standard offline attacks"
    } else {
        "Moderate — consider 16+ characters"
    }
}

fn try_handle_password_generation_chat(msg: &str) -> Result<Option<String>> {
    let lower = msg.to_ascii_lowercase();
    let mentions_pwd = lower.contains("password")
        || lower.contains("passphrase")
        || lower.contains("pasword")
        || lower.contains("passwrd");
    let mentions_gen = lower.contains("generate")
        || lower.contains("create")
        || lower.contains("make ")
        || lower.contains("give me")
        || lower.contains("suggest")
        || lower.contains("banao")
        || lower.contains("bana do")
        || lower.contains("password do")
        || lower.contains("password de")
        || lower.contains("chahiye")
        || lower.contains("strong password")
        || lower.contains("ak strong")
        || lower.contains("ek strong")
        || lower.contains("random password");

    if !mentions_pwd || !mentions_gen {
        return Ok(None);
    }

    let is_hinglish = lower.contains("hamko")
        || lower.contains("mujhe")
        || lower.contains("banao")
        || lower.contains("chahiye")
        || lower.contains("ak ")
        || lower.contains("ek ");

    // Parse passphrase vs random password
    if lower.contains("passphrase") || lower.contains("memorable") {
        let phrase = generate_passphrase(5)?;
        let score = calculate_password_strength(&phrase);
        let reply = if is_hinglish {
            format!(
                "Yahan ek cryptographically secure passphrase hai (OS CSPRNG se generate hua hai):\n\n`{phrase}`\n\n1. Strength Score: {score}/100 (Very Strong)\n2. Tip: Ise copy karke directly NullKey vault me save karein.\n3. Note: Ye LLM ne guess nahi kiya — OS CSPRNG se true random bana hai."
            )
        } else {
            format!(
                "Here is a cryptographically random passphrase generated offline via OS CSPRNG:\n\n`{phrase}`\n\n1. Strength Score: {score}/100\n2. Memorable word separation + symbol + digits for high entropy.\n3. Generated directly with CSPRNG (never invented by the LLM)."
            )
        };
        return Ok(Some(reply));
    }

    // Parse requested length or range (e.g. `20–24`, `between 20 and 24`, `18 characters`).
    let mut target_len = 20usize;
    if let Some(caps) = RANGE_RE.captures(msg) {
        let a = caps[1].parse::<usize>().unwrap_or(20).clamp(12, 64);
        let b = caps[2].parse::<usize>().unwrap_or(a).clamp(12, 64);
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        target_len = lo + random_idx(hi - lo + 1)?;
    } else if let Some(caps) = SINGLE_LEN_RE.captures(msg) {
        target_len = caps[1].parse::<usize>().unwrap_or(20).clamp(12, 64);
    }

    // Parse requested count ("only one" -> 1).
    let count = if lower.contains("only one")
        || lower.contains("single")
        || lower.contains("sirf ek")
        || lower.contains("ek strong")
        || lower.contains("ak strong")
    {
        1usize
    } else if let Some(caps) = COUNT_RE.captures(msg) {
        caps[1].parse::<usize>().unwrap_or(1).clamp(1, 5)
    } else {
        1usize
    };

    // Parse character class preferences & custom special character list.
    let use_upper = !lower.contains("no uppercase") && !lower.contains("without uppercase");
    let use_lower = !lower.contains("no lowercase") && !lower.contains("without lowercase");
    let use_digits = !lower.contains("no number") && !lower.contains("without number");
    let no_sym = lower.contains("no symbol")
        || lower.contains("without symbol")
        || lower.contains("no special");
    let custom_syms = if no_sym {
        None
    } else if let Some(caps) = PAREN_SYMBOLS_RE.captures(msg) {
        Some(caps[1].to_string())
    } else {
        Some("@#$%&!".to_string())
    };
    let use_sym = custom_syms.is_some();

    let mut lines = Vec::new();
    if is_hinglish {
        lines.push(if count == 1 {
            "Yahan aapka ultra-strong random password hai (OS CSPRNG se generate hua hai):".into()
        } else {
            format!("Yahan {count} ultra-strong random passwords hain (OS CSPRNG se generate hue):")
        });
    } else {
        lines.push(if count == 1 {
            "Here is your cryptographically strong password (generated offline via OS CSPRNG):".into()
        } else {
            format!("Here are {count} cryptographically strong passwords (generated offline via OS CSPRNG):")
        });
    }
    lines.push(String::new());

    let mut last_entropy = 0.0;
    let mut last_score = 0u8;
    for i in 0..count {
        let pwd = generate_password_custom(
            target_len,
            use_upper,
            use_lower,
            use_digits,
            custom_syms.as_deref(),
        )?;
        last_score = calculate_password_strength(&pwd);
        last_entropy = estimate_entropy_bits(&pwd, use_upper, use_lower, use_digits, use_sym);
        if count == 1 {
            lines.push(format!("`{pwd}`"));
        } else {
            lines.push(format!("{}. `{pwd}`", i + 1));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        "1. Length: {target_len} characters · Strength: {last_score}/100 ({})",
        get_strength_label(last_score).label
    ));
    lines.push(format!(
        "2. Entropy: ~{last_entropy:.0} bits · {}",
        format_crack_estimate(last_entropy)
    ));
    lines.push(if is_hinglish {
        "3. Privacy Note: Ye password LLM ne invent nahi kiya — OS CSPRNG se real random bana hai. Isse reuse na karein aur copy karne par NullKey Win+V history se block karke 30s me clear kar deta hai.".into()
    } else {
        "3. Security Note: True CSPRNG randomness (never guessed by the LLM). Never reuse it across sites, and store it inside your NullKey vault with 2FA enabled.".into()
    });

    Ok(Some(lines.join("\n")))
}

fn try_handle_greeting_or_help(msg: &str) -> Option<String> {
    let lower = msg.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "hi" | "hello" | "hey" | "namaste" | "hii" | "helo"
    ) {
        return Some(
            "Hello! I am NullKey AI, your offline Security & Password Assistant. You can ask me to:\n1. Generate ultra-strong CSPRNG passwords or passphrases (e.g. 'Generate a 22-character password').\n2. Explain phishing, 2FA/TOTP, post-quantum crypto, SSH keys, or Quantum Safe.\n3. Guide you on securing your NullKey vault, backups, and recovery kit.".into(),
        );
    }
    if lower.contains("what can you do")
        || lower.contains("kya kar sakte ho")
        || lower.contains("help")
    {
        return Some(
            "Here is what I can help with inside NullKey:\n1. True Random Passwords: Ask for any length (12–64), range (20–24), symbols, or passphrase — generated via OS CSPRNG, never guessed by an LLM.\n2. Security Q&A: Password hygiene, 2FA/TOTP, Passkeys, phishing detection, SSH keys, .env safety, and post-quantum encryption.\n3. NullKey Guidance: Quantum Safe (Spec 34), Duress Decoy Vault, Shamir recovery, Windows Hello/FIDO2, Secure Share, and Behavioral Biometrics v2.\n4. Secure Notes Polishing: Open any Note in Edit mode and click 'Polish with AI' to rewrite or structure it cleanly.".into(),
        );
    }
    None
}

fn is_security_domain_prompt(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "password",
        "passphrase",
        "pasword",
        "login",
        "credential",
        "2fa",
        "mfa",
        "totp",
        "otp",
        "auth",
        "encrypt",
        "decrypt",
        "cipher",
        "crypto",
        "quantum",
        "pqc",
        "ml-kem",
        "ml-dsa",
        "x25519",
        "ed25519",
        "aes",
        "chacha",
        "argon2",
        "hash",
        "sha",
        "salt",
        "pepper",
        "key",
        "ssh",
        "pem",
        "jks",
        "pfx",
        "env",
        "token",
        "secret",
        "api key",
        "breach",
        "leak",
        "hibp",
        "phish",
        "scam",
        "homograph",
        "url",
        "domain",
        "hack",
        "attack",
        "brute",
        "crack",
        "entropy",
        "malware",
        "ransom",
        "virus",
        "spyware",
        "vpn",
        "firewall",
        "wi-fi",
        "wifi",
        "ssl",
        "tls",
        "https",
        "certificate",
        "backup",
        "restore",
        "shamir",
        "recovery",
        "duress",
        "decoy",
        "vault",
        "nullkey",
        "biometric",
        "hello",
        "fido",
        "passkey",
        "yubikey",
        "clipboard",
        "note",
        "card",
        "cvv",
        "luhn",
        "identity",
        "privacy",
        "security",
        "secure",
        "safe",
        "protect",
        "share",
        "tunnel",
        "audit",
        "threat",
        "risk",
        "rotate",
        "weak",
        "reused",
        "strong",
        "suraksha",
        "khata",
        "bachao",
        "kaise",
        "gpu",
        "cpu",
        "model",
        "gemma",
        "zeroize",
        "ram",
        "memory",
        "tamper",
        "mirror",
        "shred",
        "autofill",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn fallback_security_answer(msg: &str) -> String {
    let lower = msg.to_ascii_lowercase();
    if (lower.contains("protect") && lower.contains("vault"))
        || lower.contains("how does nullkey")
        || lower.contains("ml-kem")
        || lower.contains("post-quantum")
    {
        return "How NullKey protects your vault:\n1. Master Password Derivation: Argon2id + local pepper.key turns your Master Password into your Master KEK.\n2. Hybrid Post-Quantum Keys: ML-KEM-1024 + X25519 (FIPS 203) wraps keys and ML-DSA-65 + Ed25519 (FIPS 204) signs headers, manifests, and updates.\n3. Per-Field Encryption: Every secret is sealed with XChaCha20-Poly1305 inside local SQLite (zero telemetry).\n4. RAM Hygiene: Rust Zeroizing + Win32 VirtualLock pins keys and wipes them immediately on Ctrl+L, idle timeout, or Win+L.\n5. Extra Defenses: Win+V Clipboard Shield, Duress Decoy Vault, Behavioral Biometrics v2, and external Audit Log Anchor.".into();
    }
    if lower.contains("master password") || lower.contains("2fa") || lower.contains("totp") {
        return "Best practices for Master Password and 2FA:\n1. Use a unique 4 to 6 word passphrase (20+ characters) that you never use anywhere else.\n2. Enable TOTP 2FA in NullKey Settings and store your 2FA backup codes offline.\n3. Create a Shamir M-of-N Recovery Kit and keep the shares in separate physical places.\n4. Add Windows Hello or a FIDO2 security key for fast, phishing-resistant local unlock.\n5. Never share your Master Password or copy it into cloud notes or chat apps.".into();
    }
    if lower.contains("rotate") || lower.contains("weak") || lower.contains("reused") {
        return "Safe plan to rotate weak or reused passwords:\n1. Open Health Dashboard inside NullKey and sort by Breached, Reused, and Weak.\n2. Start with high-impact accounts first: Email, Banking, Cloud, GitHub, and Domain registrars.\n3. Generate a unique 20+ character CSPRNG password for each account (never tweak an old one).\n4. Enable TOTP 2FA or Passkeys on every account while updating the password.\n5. Save each update in NullKey immediately — Version History keeps older passwords safely in case a site fails.".into();
    }
    if lower.contains("phish") || lower.contains("lookalike") || lower.contains("url") {
        return "How to spot phishing and lookalike links:\n1. Check the registered domain (e.g. paypal.com, not paypal.com.verify-login.net). NullKey uses the Mozilla Public Suffix List (psl) to verify this.\n2. Watch for Cyrillic/Unicode lookalikes (e.g. pаypal.com) and digit swaps (paypa1.com).\n3. Never enter passwords or 6-digit OTPs from urgent email/SMS links — open the site directly from a bookmark.\n4. Use NullKey's Analyze Password -> URL Detector tab before clicking suspicious domains.".into();
    }
    if lower.contains("ssh") || lower.contains(".env") || lower.contains("cli") {
        return "Keeping SSH keys and .env secrets off plaintext disk:\n1. Import SSH private keys into NullKey's File Locker and enable the Built-in Encrypted SSH Agent (Windows Named Pipe) — private keys stay in RAM.\n2. Replace plaintext .env files with nk:// vault references and launch apps via apm-cli run --env-file .env.nk -- <command>.\n3. Child-process secrets stay in RAM only, and stdout/stderr output masks leaked secrets as [NK_REDACTED].".into();
    }
    if lower.contains("quantum safe") || lower.contains("nkfile2") || lower.contains("folder") {
        return "Quantum Safe (Spec 34) encrypts any file or folder on C:, D:, or USB drives:\n1. Real filenames and folder trees are hidden inside signed manifest.nkidx with random UUID .nkblob files.\n2. Fixed-stride NKFILE2 chunks allow instant O(1) video/audio seeking via nksafe:// with zero plaintext written to disk.\n3. Verified encryption checks Poly1305 + SHA-256 read-back before optional original source deletion/shredding.\n4. Enable Tamper Monitor, Active Handle Lock, and Shadow Mirror Auto-Heal inside Shield & Monitor.".into();
    }
    if lower.contains("strong") || lower.contains("check") || lower.contains("analyze") {
        return "To check a password safely, use the Analyze Password tab (it evaluates entropy and optional HIBP k-anonymity locally without sending your password anywhere). For maximum security, aim for 16 to 24+ unique random characters with uppercase, lowercase, numbers, and symbols, and never reuse it across sites.".into();
    }
    "Here is a quick security checklist for your question:\n1. Always use unique 16+ character CSPRNG passwords per site (ask me to generate one anytime).\n2. Enable TOTP 2FA and store recovery codes separately inside NullKey.\n3. Verify URLs carefully to avoid lookalike phishing domains.\n4. For deeper offline answers, download Google Gemma 3 in the Local Model (C: / D:) tab or connect your private PQC gateway.".into()
}

// ---------- Secure Note Polishing (Privacy-Safe Offline Fallback + LLM Guard) ----------

fn note_contains_sensitive_tokens(text: &str) -> bool {
    if text.contains("BEGIN PRIVATE KEY")
        || text.contains("BEGIN OPENSSH PRIVATE KEY")
        || text.contains("BEGIN RSA PRIVATE KEY")
        || text.contains("-----BEGIN ")
    {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("seed phrase") || lower.contains("mnemonic") || lower.contains("recovery key")
    {
        return true;
    }
    redact_sensitive(text) != text
}

fn note_preserves_key_length(orig: &str, polished: &str, style: NoteRewriteStyle) -> bool {
    let orig_len = orig.chars().count();
    let pol_len = polished.chars().count();
    match style {
        NoteRewriteStyle::Concise => pol_len >= 8 && pol_len <= orig_len.saturating_mul(2) + 80,
        _ => pol_len * 2 >= orig_len && pol_len <= orig_len.saturating_mul(3) + 200,
    }
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn normalize_spacing(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_literal_note_line(line: &str) -> bool {
    line.contains("-----") || line.contains("://") || (line.contains('=') && !line.contains(' '))
}

/// Deterministic, lossless local note polisher — never drops URLs, numbers, keys, or PINs.
pub fn deterministic_polish_note(title: &str, content: &str, style: NoteRewriteStyle) -> String {
    let raw_lines: Vec<String> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            // Leave PEM / key / code-like lines completely untouched.
            if is_literal_note_line(l) {
                l.to_string()
            } else {
                normalize_spacing(l)
            }
        })
        .collect();

    if raw_lines.is_empty() {
        return String::new();
    }

    match style {
        NoteRewriteStyle::FixGrammar => raw_lines
            .into_iter()
            .map(|l| {
                if is_literal_note_line(&l) {
                    return l;
                }
                let mut fixed = capitalize_first(&l);
                if fixed.len() > 20
                    && !fixed.contains(':')
                    && !fixed.ends_with(['.', '!', '?', ',', ';'])
                {
                    fixed.push('.');
                }
                fixed
            })
            .collect::<Vec<_>>()
            .join("\n"),
        NoteRewriteStyle::Concise => {
            let mut out = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for l in raw_lines {
                let key = l.to_ascii_lowercase();
                if seen.insert(key) {
                    if is_literal_note_line(&l) {
                        out.push(l);
                    } else {
                        out.push(capitalize_first(&l));
                    }
                }
            }
            out.join("\n")
        }
        NoteRewriteStyle::Structured => {
            let mut out = Vec::new();
            if !title.trim().is_empty() {
                out.push(title.trim().to_string());
                out.push(String::new());
            }
            for (idx, l) in raw_lines.into_iter().enumerate() {
                if l.contains("-----") || (l.contains('=') && !l.contains(' ')) {
                    out.push(l);
                    continue;
                }
                let stripped = l.trim_start_matches(['•', '-', '*']).trim_start();
                if stripped.contains("://") {
                    out.push(format!("{}. {stripped}", idx + 1));
                } else if stripped.contains(':') {
                    out.push(format!("• {}", capitalize_first(stripped)));
                } else {
                    out.push(format!("{}. {}", idx + 1, capitalize_first(stripped)));
                }
            }
            out.join("\n")
        }
        NoteRewriteStyle::Improve => {
            let mut out = Vec::new();
            for l in raw_lines {
                if is_literal_note_line(&l) {
                    out.push(l);
                    continue;
                }
                let cleaned = l.trim_start_matches(['•', '-', '*']).trim_start();
                let mut line = capitalize_first(cleaned);
                if line.len() > 18 && !line.contains(':') && !line.ends_with(['.', '!', '?', ';']) {
                    line.push('.');
                }
                if l.starts_with(['•', '-', '*']) {
                    out.push(format!("• {line}"));
                } else {
                    out.push(line);
                }
            }
            out.join("\n\n")
        }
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
    use super::{
        NoteRewriteStyle, deterministic_polish_note, fallback_security_answer,
        is_security_domain_prompt, strip_markdown_noise, try_handle_password_generation_chat,
    };
    use crate::sanitize::{is_degenerate_ai_output, sanitize_ai_response_preserve_lines};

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

    #[test]
    fn password_chat_intent_generates_exact_csprng_password_for_en_and_hinglish() {
        let prompt = "Generate an extremely strong and highly secure password between 20–24 characters long. Use uppercase (A–Z), lowercase (a–z), numbers (0–9), and special characters (@, #, $, %, &, !). Generate only one password.";
        let out = try_handle_password_generation_chat(prompt)
            .unwrap()
            .expect("should route to CSPRNG");
        let start = out.find('`').unwrap() + 1;
        let end = out[start..].find('`').unwrap() + start;
        let pwd = &out[start..end];
        assert!((20..=24).contains(&pwd.len()));
        assert!(pwd.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pwd.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pwd.chars().any(|c| c.is_ascii_digit()));
        assert!(pwd.chars().any(|c| "@#$%&!".contains(c)));
        assert!(!out.contains("A1234567890"));

        let hinglish = try_handle_password_generation_chat("hamko ak strong password do")
            .unwrap()
            .expect("should route hinglish");
        assert!(hinglish.contains("OS CSPRNG"));
        assert!(!is_degenerate_ai_output(&hinglish));
    }

    #[test]
    fn security_domain_guard_and_degenerate_detector_work() {
        assert!(is_security_domain_prompt(
            "How does ML-KEM-1024 protect my vault?"
        ));
        assert!(is_security_domain_prompt("SSH key ko safe kaise rakhein?"));
        assert!(!is_security_domain_prompt(
            "Write me a pasta recipe for dinner"
        ));
        assert!(!is_security_domain_prompt(
            "Who won yesterday's cricket match?"
        ));

        let bullet_spam = "• • • • • • • • • • • • • • • • • • • •";
        assert!(is_degenerate_ai_output(bullet_spam));

        let fake_list = "• A1234567890\n• B7890123456\n• C@#$%&%\n• D1234567890";
        assert!(is_degenerate_ai_output(fake_list));

        let clean = fallback_security_answer("How does NullKey protect my vault?");
        assert!(!is_degenerate_ai_output(&clean));
        assert!(clean.contains("ML-KEM-1024"));
    }

    #[test]
    fn preserve_lines_sanitizer_and_note_polisher_keep_structure_and_secrets() {
        let multi = "Line one.\nLine two.\n".repeat(4);
        let san = sanitize_ai_response_preserve_lines(&multi, 2000);
        assert!(san.contains('\n'));
        assert!(!san.contains("Line one.\nLine two.\nLine one."));

        let raw_note =
            "  wifi name:   office5g  \n  https://router.local:8443 \n  call vendor on monday   ";
        let structured =
            deterministic_polish_note("Office Setup", raw_note, NoteRewriteStyle::Structured);
        assert!(structured.contains("Office Setup"));
        assert!(structured.contains("https://router.local:8443"));
        assert!(structured.contains("office5g"));
    }
}
