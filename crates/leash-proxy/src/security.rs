use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use leash_core::LeashConfig;
use serde_json::{json, Value};

/// Validate `Origin` (and `Host` for DNS rebinding defense) on sensitive endpoints
/// (`/mcp` and `/ws/telemetry`). Returns `403 Forbidden` if an unauthorized Origin is present.
pub fn validate_origin_and_host(
    headers: &HeaderMap,
    config: &LeashConfig,
) -> Result<(), (StatusCode, Json<Value>)> {
    if let Some(origin_val) = headers.get(axum::http::header::ORIGIN) {
        let origin = origin_val.to_str().unwrap_or("");
        if !config.is_origin_allowed(origin) {
            tracing::warn!(origin = origin, "rejected request with unauthorized Origin header");
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": {
                        "type": "forbidden_origin",
                        "message": format!("Origin '{}' is not permitted by LEASH security policy", origin)
                    }
                })),
            ));
        }
    }

    if let Some(host_val) = headers.get(axum::http::header::HOST) {
        let host = host_val.to_str().unwrap_or("").trim().to_lowercase();
        let host_without_port = strip_port(&host);
        let is_loopback = matches!(host_without_port, "127.0.0.1" | "localhost" | "[::1]" | "::1");
        let matches_bind = host == config.server.bind_addr.to_lowercase();
        if !is_loopback && !matches_bind {
            tracing::warn!(host = host, "rejected request with non-loopback Host header (DNS rebinding guard)");
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": {
                        "type": "forbidden_host",
                        "message": format!("Host '{}' is rejected by LEASH DNS rebinding protection", host)
                    }
                })),
            ));
        }
    }

    Ok(())
}

fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        if let Some(idx) = host.find(']') {
            return &host[..=idx];
        }
        return host;
    }
    host.split(':').next().unwrap_or(host)
}

/// Extract a session identifier from standard LEASH or MCP headers.
pub fn session_id_from_headers(headers: &HeaderMap) -> String {
    for key in ["x-leash-session-id", "mcp-session-id"] {
        if let Some(val) = headers.get(key) {
            if let Ok(s) = val.to_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }
    "default-session".to_string()
}
