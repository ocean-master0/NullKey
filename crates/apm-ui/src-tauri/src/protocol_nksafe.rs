//! Custom `nksafe://` streaming preview protocol for `Spec 34` Quantum Safe.
//!
//! Serves HTTP `206 Partial Content` / `200 OK` byte-range slices directly from encrypted
//! `NKFILE2` blobs in memory with zero plaintext written to disk and strict `no-store` headers.
//! Every preview URL embeds a 256-bit ephemeral CSPRNG token revoked instantly on close/lock.

use apm_crypto::nkfile2::{ByteRangeParse, parse_http_byte_range};
use apm_services::quantum_safe::read_entry_range;
use tauri::http::{Request, Response, StatusCode, header};

use crate::state::SharedState;

const MAX_STREAM_SLICE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB max per Range response
const MAX_FULL_INLINE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB max for Range-less image/PDF inline view

fn error_response(status: StatusCode, msg: &str) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header(header::PRAGMA, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(msg.as_bytes().to_vec())
        .unwrap_or_else(|_| Response::new(Vec::new()))
}

fn extract_token(uri_path: &str) -> Option<&str> {
    // Matches `/preview/<token>` or `/preview/<token>/<ignored-filename>`
    let trimmed = uri_path.trim_start_matches('/');
    let rest = trimmed.strip_prefix("preview/")?;
    let token = rest.split('/').next().unwrap_or(rest).trim();
    if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token)
    } else {
        None
    }
}

pub fn handle_nksafe_request(
    shared: &SharedState,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let Some(token) = extract_token(request.uri().path()) else {
        return error_response(StatusCode::NOT_FOUND, "Invalid preview token");
    };

    let range_hdr = request
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok());

    // Clone the `Arc<UnlockedSafe>` under a brief read lock so decryption happens outside the state lock.
    let (token_meta, unlocked) = {
        let Ok(guard) = shared.try_read() else {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, "Vault busy");
        };
        if guard.require_session().is_err() {
            return error_response(
                StatusCode::FORBIDDEN,
                "Vault locked or verification required",
            );
        }
        let Some(meta) = guard.safe_preview_tokens.lookup(token) else {
            return error_response(StatusCode::FORBIDDEN, "Preview session expired or revoked");
        };
        let Some(safe_arc) = guard.unlocked_safes.get(&meta.safe_id).cloned() else {
            return error_response(StatusCode::FORBIDDEN, "Quantum Safe is locked");
        };
        (meta, safe_arc)
    };

    let total = token_meta.plain_size;
    let is_streaming_media = token_meta.content_type.starts_with("video/")
        || token_meta.content_type.starts_with("audio/");
    let (start, end, is_partial) = match parse_http_byte_range(range_hdr, total) {
        ByteRangeParse::Unsatisfiable => {
            return Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
                .header(header::PRAGMA, "no-cache")
                .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                .body(Vec::new())
                .unwrap_or_else(|_| Response::new(Vec::new()));
        }
        ByteRangeParse::Range(s, e) => (
            s,
            e.min(s.saturating_add(MAX_STREAM_SLICE_BYTES - 1))
                .min(total.saturating_sub(1)),
            true,
        ),
        ByteRangeParse::None => {
            if total == 0 {
                (0, 0, false)
            } else if is_streaming_media && total > MAX_STREAM_SLICE_BYTES {
                (0, MAX_STREAM_SLICE_BYTES - 1, true)
            } else if total > MAX_FULL_INLINE_BYTES {
                return error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "File too large for inline preview — use Decrypt & Export",
                );
            } else {
                (0, total.saturating_sub(1), false)
            }
        }
    };

    let data = if total == 0 {
        zeroize::Zeroizing::new(Vec::new())
    } else {
        match read_entry_range(&unlocked, &token_meta.entry_id, start, end) {
            Ok(buf) => buf,
            Err(_) => {
                return error_response(StatusCode::INTERNAL_SERVER_ERROR, "Decryption failed");
            }
        }
    };

    let ct_lower = token_meta.content_type.to_ascii_lowercase();
    let is_active_doc = ct_lower.starts_with("text/html")
        || ct_lower.starts_with("application/xhtml")
        || ct_lower.contains("svg");

    let mut builder = Response::builder()
        .status(if is_partial {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        })
        .header(header::CONTENT_TYPE, token_meta.content_type)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, data.len().to_string())
        .header(
            header::CONTENT_DISPOSITION,
            if is_active_doc {
                "attachment"
            } else {
                "inline"
            },
        )
        .header(
            header::CONTENT_SECURITY_POLICY,
            "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'",
        )
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header(header::PRAGMA, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");

    if is_partial {
        builder = builder.header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total}"),
        );
    }

    // Move out of `Zeroizing` only into the final HTTP response buffer.
    let body_bytes = data.to_vec();
    drop(data);

    builder
        .body(body_bytes)
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "Response error"))
}
