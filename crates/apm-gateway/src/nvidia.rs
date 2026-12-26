use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::anonymizer::anonymize_message;

static THINK_TAG_1: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<\s*think[^>]*>.*?<\s*/\s*think\s*>").unwrap());
static THINK_TAG_2: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<\s*thinking[^>]*>.*?<\s*/\s*thinking\s*>").unwrap());
static THINK_TAG_3: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\[\s*think[^]]*\].*?\[\s*/\s*think\s*\]").unwrap());
static SENT_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[.?!]\s*").unwrap());

#[derive(Debug, Clone)]
pub struct NvidiaConfig {
    pub api_key: String,
    pub api_url: String,
    pub model: String,
    pub max_tokens: u32,
    pub temperature: f32,
    pub top_p: f32,
    pub stream: bool,
    pub thinking: bool,
    pub thinking_operations: HashSet<String>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
}

impl Default for NvidiaConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl NvidiaConfig {
    pub fn from_env() -> Self {
        let env_bool = |k: &str| -> bool {
            std::env::var(k)
                .map(|v| {
                    matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                })
                .unwrap_or(false)
        };
        let thinking_operations = std::env::var("NVIDIA_THINKING_OPERATIONS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let api_url = std::env::var("NVIDIA_API_URL")
            .unwrap_or_else(|_| "https://integrate.api.nvidia.com/v1/chat/completions".into());
        Self {
            api_key: std::env::var("NVIDIA_API_KEY")
                .unwrap_or_default()
                .trim()
                .to_string(),
            api_url,
            model: std::env::var("NVIDIA_MODEL").unwrap_or_else(|_| "moonshotai/kimi-k2.6".into()),
            max_tokens: std::env::var("NVIDIA_MAX_TOKENS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(4096),
            temperature: std::env::var("NVIDIA_TEMPERATURE")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.3),
            top_p: std::env::var("NVIDIA_TOP_P")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1.0),
            stream: env_bool("NVIDIA_STREAM"),
            thinking: env_bool("NVIDIA_THINKING"),
            thinking_operations,
            connect_timeout: Duration::from_secs(
                std::env::var("NVIDIA_CONNECT_TIMEOUT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(15),
            ),
            read_timeout: Duration::from_secs(
                std::env::var("NVIDIA_READ_TIMEOUT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(120),
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiOperationResponse {
    pub operation: String,
    pub result: String,
    pub timestamp: u64,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub struct NvidiaClient {
    config: NvidiaConfig,
    http: Client,
}

impl NvidiaClient {
    pub fn new(config: NvidiaConfig) -> Self {
        let http = Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.read_timeout)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self { config, http }
    }

    pub fn config(&self) -> &NvidiaConfig {
        &self.config
    }

    fn max_tokens_for_operation(&self, operation: &str) -> u32 {
        let cap = match operation {
            "analyze_password" => 1024,
            "suggest_password" => 512,
            "security_audit" => 768,
            "chat" => 2048,
            _ => self.config.max_tokens,
        };
        self.config.max_tokens.min(cap)
    }

    /// Build anonymized system + user messages for each supported operation.
    pub fn build_messages(&self, operation: &str, data: &Value) -> Option<Vec<Value>> {
        let system = json!({
            "role": "system",
            "content": concat!(
                "You are a concise cybersecurity assistant for a desktop password manager. ",
                "Never ask for or reveal passwords, API keys, tokens, or secrets. ",
                "Always respond in the same language the user wrote to you. ",
                "Output ONLY your final answer. Do NOT output any internal reasoning or thinking process."
            )
        });

        match operation {
            "chat" => {
                let raw_msg = data.get("message").and_then(|v| v.as_str()).unwrap_or("");
                let clean_msg = anonymize_message(raw_msg);
                let mut msgs = vec![system];
                if let Some(history) = data.get("history").and_then(|v| v.as_array()) {
                    for h in history {
                        // Allowlist chat history roles strictly to prevent system/developer role injection (`BUG-046`).
                        let role = match h.get("role").and_then(|v| v.as_str()) {
                            Some("assistant") => "assistant",
                            _ => "user",
                        };
                        let content = anonymize_message(
                            h.get("content").and_then(|v| v.as_str()).unwrap_or(""),
                        );
                        msgs.push(json!({ "role": role, "content": content }));
                    }
                }
                msgs.push(json!({ "role": "user", "content": clean_msg }));
                Some(msgs)
            }
            "analyze_password" => {
                let meta = data.get("password_metadata").cloned().unwrap_or(json!({}));
                let clean_meta = anonymize_message(&meta.to_string());
                Some(vec![
                    system,
                    json!({
                        "role": "user",
                        "content": format!(
                            "Analyze this password metadata. Never ask for the password. Metadata: {}. Maximum 3 short sentences. Be specific, no generic advice.",
                            clean_meta
                        )
                    }),
                ])
            }
            "suggest_password" => {
                let raw_ctx = data.get("context").and_then(|v| v.as_str()).unwrap_or("");
                let ctx = if raw_ctx.is_empty() {
                    String::new()
                } else {
                    format!("Context: {}. ", anonymize_message(raw_ctx))
                };
                let length = data
                    .get("length")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(16)
                    .clamp(12, 128);
                Some(vec![
                    system,
                    json!({
                        "role": "user",
                        "content": format!(
                            "Generate 2 secure {length}-character passwords. {ctx}Return only passwords, one per line, no markdown."
                        )
                    }),
                ])
            }
            "security_audit" => {
                let total = data.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
                let weak = data.get("weak_count").and_then(|v| v.as_u64()).unwrap_or(0);
                let medium = data
                    .get("medium_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let strong = data
                    .get("strong_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                Some(vec![
                    system,
                    json!({
                        "role": "user",
                        "content": format!(
                            "Password vault audit summary: total={total}, weak={weak}, medium={medium}, strong={strong}. Return only 4 short bullet points: one assessment and three priorities."
                        )
                    }),
                ])
            }
            _ => None,
        }
    }

    /// Execute NVIDIA NIM call with automatic retry, SSE parsing, think-tag stripping,
    /// readability heuristic, and deterministic fallback if upstream is unavailable/unconfigured.
    pub async fn call_or_fallback(
        &self,
        operation: &str,
        data: &Value,
    ) -> Option<AiOperationResponse> {
        let mut messages = self.build_messages(operation, data)?;

        if !self.config.api_key.is_empty() {
            let mut stream = self.config.stream;
            for _attempt in 0..2 {
                let auth = if self
                    .config
                    .api_key
                    .to_ascii_lowercase()
                    .starts_with("bearer ")
                {
                    self.config.api_key.clone()
                } else {
                    format!("Bearer {}", self.config.api_key)
                };

                let mut body = json!({
                    "model": self.config.model,
                    "messages": messages,
                    "max_tokens": self.max_tokens_for_operation(operation),
                    "temperature": self.config.temperature,
                    "top_p": self.config.top_p,
                    "stream": stream,
                });
                if self.config.thinking
                    && self.config.thinking_operations.contains(operation)
                    && !stream
                {
                    body["chat_template_kwargs"] = json!({ "thinking": true });
                }

                let accept = if stream {
                    "text/event-stream"
                } else {
                    "application/json"
                };

                let api_url_ok = {
                    let raw = self.config.api_url.trim();
                    if raw.starts_with("https://") {
                        raw.len() > "https://".len()
                    } else if let Some(rest) = raw.strip_prefix("http://") {
                        let host_port = rest.split('/').next().unwrap_or("");
                        let host = if let Some(b) = host_port.strip_prefix('[') {
                            b.split(']').next().unwrap_or("")
                        } else {
                            host_port.split(':').next().unwrap_or("")
                        };
                        matches!(
                            host.to_ascii_lowercase().as_str(),
                            "127.0.0.1" | "localhost" | "::1"
                        )
                    } else {
                        false
                    }
                };
                if !api_url_ok {
                    tracing::error!("Blocked non-HTTPS non-loopback NVIDIA_API_URL");
                    let ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    return Some(AiOperationResponse {
                        operation: operation.to_string(),
                        result: "Gateway upstream endpoint blocked by HTTPS policy.".into(),
                        timestamp: ts,
                        model: self.config.model.clone(),
                        fallback: Some(true),
                        reason: Some("insecure_upstream_url".into()),
                    });
                }

                let res = self
                    .http
                    .post(&self.config.api_url)
                    .header("Authorization", auth)
                    .header("Content-Type", "application/json")
                    .header("Accept", accept)
                    .json(&body)
                    .send()
                    .await;

                let resp = match res {
                    Ok(r) => r,
                    Err(err) => {
                        tracing::warn!(error = %err, "NVIDIA NIM request error; falling back to non-stream/fallback");
                        stream = false;
                        continue;
                    }
                };

                let status = resp.status();
                if matches!(status.as_u16(), 502..=504) && stream {
                    stream = false;
                    continue;
                }
                if !status.is_success() {
                    tracing::error!(status = %status, "NVIDIA NIM non-success status");
                    break;
                }

                const MAX_UPSTREAM_BODY_BYTES: usize = 4 * 1024 * 1024;
                let mut raw_bytes = Vec::new();
                let mut resp = resp;
                let mut read_ok = true;
                while let Ok(Some(chunk)) = resp.chunk().await {
                    if raw_bytes.len().saturating_add(chunk.len()) > MAX_UPSTREAM_BODY_BYTES {
                        tracing::error!("NVIDIA NIM response exceeded 4 MiB safety cap");
                        read_ok = false;
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk);
                }
                if !read_ok {
                    stream = false;
                    continue;
                }
                let text_body = match String::from_utf8(raw_bytes) {
                    Ok(t) => t,
                    Err(_) => {
                        stream = false;
                        continue;
                    }
                };

                let raw_content = if stream {
                    parse_sse_stream_text(&text_body)
                } else {
                    parse_json_completion(&text_body)
                };

                let cleaned = strip_thinking_tags(&raw_content);
                let acceptable = if operation == "suggest_password" {
                    cleaned.lines().any(|l| l.trim().len() >= 12)
                } else {
                    is_readable_response(&cleaned)
                };
                if acceptable {
                    return Some(AiOperationResponse {
                        operation: operation.to_string(),
                        result: cleaned,
                        timestamp: crate::rate_limit::ReplayCache::unix_now(),
                        model: self.config.model.clone(),
                        fallback: None,
                        reason: None,
                    });
                }

                messages = reinforce_no_think_prompt(&messages);
                stream = false;
            }
        }

        fallback_ai_response(operation, data, "NVIDIA API unavailable or not configured")
    }
}

pub fn strip_thinking_tags(text: &str) -> String {
    let s1 = THINK_TAG_1.replace_all(text, "");
    let s2 = THINK_TAG_2.replace_all(&s1, "");
    let s3 = THINK_TAG_3.replace_all(&s2, "");
    s3.trim().to_string()
}

pub fn is_readable_response(text: &str) -> bool {
    if text.len() < 15 {
        return false;
    }
    let fragments: Vec<&str> = SENT_SPLIT.split(text).collect();
    if fragments.len() >= 4 {
        let very_short = fragments
            .iter()
            .filter(|f| {
                let len = f.trim().len();
                (1..=3).contains(&len)
            })
            .count();
        if (very_short as f64) / (fragments.len() as f64) > 0.35 {
            return false;
        }
    }
    let symbols = text
        .chars()
        .filter(|c| {
            !c.is_alphanumeric()
                && !c.is_whitespace()
                && !matches!(
                    c,
                    '.' | ',' | '!' | '?' | '-' | ':' | ';' | '\'' | '"' | '(' | ')'
                )
        })
        .count();
    if (symbols as f64) / (text.chars().count().max(1) as f64) > 0.25 {
        return false;
    }
    let words: Vec<&str> = text.split_whitespace().collect();
    if words.len() >= 10 {
        let short = words.iter().filter(|w| w.len() <= 2).count();
        if (short as f64) / (words.len() as f64) > 0.5 {
            return false;
        }
    }
    true
}

fn reinforce_no_think_prompt(messages: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = messages
        .iter()
        .filter(|m| m.get("role").and_then(|v| v.as_str()) != Some("system"))
        .cloned()
        .collect();
    out.insert(
        0,
        json!({
            "role": "system",
            "content": concat!(
                "You are a concise cybersecurity assistant for a desktop password manager. ",
                "Never ask for or reveal passwords, API keys, tokens, or secrets. ",
                "Always respond in the same language the user wrote to you. ",
                "CRITICAL: Output ONLY your final answer. Do NOT output any internal ",
                "reasoning, chain-of-thought, or thinking process. Respond directly."
            )
        }),
    );
    out
}

pub fn parse_json_completion(raw_json: &str) -> String {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return String::new();
    };
    let Some(first) = val
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
    else {
        return String::new();
    };
    let Some(msg) = first.get("message") else {
        return String::new();
    };
    match msg.get("content") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|part| {
                part.get("text")
                    .and_then(|t| t.as_str())
                    .or_else(|| part.as_str())
            })
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

pub fn parse_sse_stream_text(sse_body: &str) -> String {
    let mut parts = Vec::new();
    for line in sse_body.lines() {
        let trimmed = line.trim();
        let Some(data) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let payload = data.trim();
        if payload == "[DONE]" {
            break;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(payload) else {
            continue;
        };
        if let Some(choices) = chunk.get("choices").and_then(|c| c.as_array()) {
            for choice in choices {
                if let Some(content) = choice
                    .get("delta")
                    .and_then(|d| d.get("content"))
                    .and_then(|c| c.as_str())
                {
                    parts.push(content.to_string());
                }
            }
        }
    }
    parts.concat().trim().to_string()
}

pub fn fallback_ai_response(
    operation: &str,
    data: &Value,
    reason: &str,
) -> Option<AiOperationResponse> {
    let now = crate::rate_limit::ReplayCache::unix_now();
    let result = match operation {
        "security_audit" => {
            let total = data.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
            let weak = data.get("weak_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let medium = data.get("medium_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let strong = data.get("strong_count").and_then(|v| v.as_u64()).unwrap_or(0);
            format!(
                "Security Audit Summary (local fallback)\n\
                 - Total passwords: {total}\n\
                 - Weak: {weak}, Medium: {medium}, Strong: {strong}\n\
                 - Priority 1: replace weak or short passwords first.\n\
                 - Priority 2: use unique passwords for every website.\n\
                 - Priority 3: prefer 16+ character generated passwords."
            )
        }
        "analyze_password" => {
            let len = data
                .get("password_metadata")
                .and_then(|m| m.get("length"))
                .and_then(|l| l.as_u64())
                .unwrap_or(0);
            let level = if len >= 16 {
                "Strong"
            } else if len >= 10 {
                "Moderate"
            } else {
                "Weak"
            };
            format!(
                "Password analysis unavailable from NVIDIA, local fallback used. Based on metadata, this password appears {level}. Use 16+ characters, mixed character classes, and never reuse it."
            )
        }
        "suggest_password" => {
            let len = data
                .get("length")
                .and_then(|v| v.as_u64())
                .unwrap_or(16)
                .clamp(12, 128) as usize;
            const ALPHABET: &[u8] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_+=[]{}";
            let mut lines = Vec::with_capacity(2);
            for _ in 0..2 {
                let mut s = String::with_capacity(len);
                while s.len() < len {
                    let bytes = apm_crypto::memlock::random_bytes::<32>().ok()?;
                    for b in bytes {
                        if (b as usize) < (256 - (256 % ALPHABET.len())) && s.len() < len {
                            s.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
                        }
                    }
                }
                lines.push(s);
            }
            lines.join("\n")
        }
        "chat" => "NVIDIA API is temporarily unavailable. The secure PQC gateway is working; try again in a few minutes."
            .to_string(),
        _ => return None,
    };

    Some(AiOperationResponse {
        operation: operation.to_string(),
        result,
        timestamp: now,
        model: "local-fallback".to_string(),
        fallback: Some(true),
        reason: Some(reason.to_string()),
    })
}
