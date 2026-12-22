use crate::api;
use crate::llm_proxy;
use crate::mcp_http;
use crate::state::AppState;
use axum::http::HeaderValue;
use axum::routing::{any, get, post};
use axum::Router;
use std::sync::Arc;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

/// Construct the core LEASH Axum router containing:
/// - LLM SSE reverse proxies (`/v1/anthropic/*`, `/v1/openai/*`, `/v1/gemini/*`)
/// - Dual-era Streamable HTTP MCP proxy (`/mcp`)
/// - WebSocket telemetry stream (`/ws/telemetry`)
/// - Mission Control REST API (`/api/*`)
///
/// Callers (such as `leash-cli`) can attach a `.fallback(...)` handler to serve
/// the embedded React Mission Control SPA from `/`.
pub fn build_router(state: Arc<AppState>) -> Router {
    let allowed: Vec<HeaderValue> = state
        .config
        .server
        .allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();

    let cors = CorsLayer::new()
        .allow_methods(Any)
        .allow_headers(Any)
        .allow_origin(AllowOrigin::list(allowed));

    Router::new()
        // LLM reverse proxy endpoints
        .route("/v1/anthropic/{*path}", any(llm_proxy::proxy_anthropic))
        .route("/v1/openai/{*path}", any(llm_proxy::proxy_openai))
        .route("/v1/gemini/{*path}", any(llm_proxy::proxy_gemini))
        // Streamable HTTP MCP proxy (2026-07-28 + Legacy 2025-03-26/2025-11-25)
        .route("/mcp", any(mcp_http::handle_mcp_http))
        // Live telemetry WebSocket
        .route("/ws/telemetry", get(api::ws_telemetry))
        // Mission Control REST API
        .route("/api/status", get(api::get_status))
        .route("/api/sessions", get(api::list_sessions))
        .route("/api/sessions/{id}/events", get(api::get_session_events))
        .route("/api/sessions/{id}/replay", get(api::export_session_replay))
        .route("/api/intercepts", get(api::list_intercepts))
        .route(
            "/api/intercepts/{id}/resolve",
            post(api::resolve_intercept),
        )
        .route("/api/kill-all", post(api::kill_all))
        .route("/api/reset-kill", post(api::reset_kill))
        .layer(cors)
        .with_state(state)
}
