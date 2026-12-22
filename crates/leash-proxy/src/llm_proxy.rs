use crate::security::session_id_from_headers;
use crate::state::AppState;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use futures::StreamExt;
use leash_core::{EventType, RecordedEvent, TokenUsage};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;
use tokio_stream::wrappers::ReceiverStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmProvider {
    Anthropic,
    OpenAi,
    Gemini,
}

impl LlmProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            LlmProvider::Anthropic => "anthropic",
            LlmProvider::OpenAi => "openai",
            LlmProvider::Gemini => "gemini",
        }
    }
}

pub async fn proxy_anthropic(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_llm(state, LlmProvider::Anthropic, path, method, uri, headers, body).await
}

pub async fn proxy_openai(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_llm(state, LlmProvider::OpenAi, path, method, uri, headers, body).await
}

pub async fn proxy_gemini(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_llm(state, LlmProvider::Gemini, path, method, uri, headers, body).await
}

async fn proxy_llm(
    state: Arc<AppState>,
    provider: LlmProvider,
    path: String,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let start = Instant::now();
    let session_id = session_id_from_headers(&headers);
    state.register_session(&session_id);

    if state.is_killed() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": {
                    "type": "kill_switch_active",
                    "code": "KILL_ALL",
                    "message": "LEASH emergency KILL ALL switch is active. All outbound LLM calls are halted."
                }
            })),
        )
            .into_response();
    }

    // 1. Pre-flight Hard Budget Circuit Breaker
    let budget = state.config.budget.max_cost_per_run;
    let current_spend = state.get_session_spend(&session_id);
    if current_spend >= budget {
        return emit_budget_halt_response(&state, &session_id, provider, None, current_spend, budget)
            .await;
    }

    // 2. Outbound Secret Firewall + OpenAI streaming usage auto-injection on request payload
    let mut forward_body = raw_body.to_vec();
    let mut request_model = extract_model_from_path(provider, &path);
    if let Ok(body_str) = std::str::from_utf8(&forward_body) {
        let mut working_str = body_str.to_string();
        if let Ok(mut parsed) = serde_json::from_str::<Value>(&working_str) {
            if let Some(m) = parsed.get("model").and_then(|v| v.as_str()) {
                request_model = Some(m.to_string());
            }
            if maybe_inject_openai_stream_usage(provider, &path, &mut parsed) {
                if let Ok(updated) = serde_json::to_string(&parsed) {
                    working_str = updated;
                    forward_body = working_str.as_bytes().to_vec();
                }
            }
        }
        let redaction = state.firewall.redact_outbound(&working_str);
        if redaction.had_secrets() {
            let mut ev = RecordedEvent::new(&session_id, EventType::SecretRedacted);
            ev.provider = Some(provider.as_str().to_string());
            ev.model = request_model.clone();
            ev.action = "redact".to_string();
            ev.status = "redacted".to_string();
            ev.payload = json!({
                "direction": "outbound_llm_request",
                "provider": provider.as_str(),
                "path": path,
                "findings": redaction.findings,
            });
            state.emit_event(ev).await;
            forward_body = redaction.redacted_text.into_bytes();
        }
    }

    // Emit LLM_REQUEST telemetry event
    let mut req_ev = RecordedEvent::new(&session_id, EventType::LlmRequest);
    req_ev.provider = Some(provider.as_str().to_string());
    req_ev.model = request_model.clone();
    req_ev.action = "allow".to_string();
    req_ev.status = "forwarded".to_string();
    req_ev.payload = json!({
        "method": method.as_str(),
        "path": path,
        "bytes": forward_body.len(),
    });
    state.emit_event(req_ev).await;

    // 3. Build upstream URL
    let upstream_base = match provider {
        LlmProvider::Anthropic => state.config.upstreams.anthropic.trim_end_matches('/'),
        LlmProvider::OpenAi => state.config.upstreams.openai.trim_end_matches('/'),
        LlmProvider::Gemini => state.config.upstreams.gemini.trim_end_matches('/'),
    };
    let clean_path = path.trim_start_matches('/');
    let mut target_url = format!("{}/{}", upstream_base, clean_path);
    if let Some(query) = uri.query() {
        target_url.push('?');
        target_url.push_str(query);
    }

    let req_method = reqwest::Method::from_bytes(method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::POST);
    let mut req_builder = state.http_client.request(req_method, &target_url);

    for (name, value) in &headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "connection"
                | "transfer-encoding"
                | "accept-encoding"
                | "x-leash-session-id"
        ) {
            continue;
        }
        req_builder = req_builder.header(name.as_str(), value.as_bytes());
    }

    let upstream_resp = match req_builder.body(forward_body).send().await {
        Ok(resp) => resp,
        Err(err) => {
            tracing::error!(provider = provider.as_str(), error = %err, "upstream LLM request failed");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": {
                        "type": "upstream_error",
                        "message": format!("Failed to reach {} upstream: {}", provider.as_str(), err)
                    }
                })),
            )
                .into_response();
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let resp_headers = upstream_resp.headers().clone();
    let is_sse = resp_headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);

    if is_sse {
        handle_sse_response(
            state,
            provider,
            session_id,
            request_model,
            start,
            status,
            resp_headers,
            upstream_resp,
        )
        .await
    } else {
        handle_json_response(
            state,
            provider,
            session_id,
            request_model,
            start,
            status,
            resp_headers,
            upstream_resp,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_sse_response(
    state: Arc<AppState>,
    provider: LlmProvider,
    session_id: String,
    initial_model: Option<String>,
    start: Instant,
    status: StatusCode,
    resp_headers: reqwest::header::HeaderMap,
    upstream_resp: reqwest::Response,
) -> Response {
    let budget = state.config.budget.max_cost_per_run;
    let mut tracker = SseUsageTracker::new(provider, initial_model.clone());
    let mut upstream_stream = upstream_resp.bytes_stream();
    let mut last_recorded_cost = 0.0_f64;

    // Peek the first chunk so that if initial usage (e.g. message_start input_tokens)
    // immediately breaks the budget, we drop the upstream stream and return HTTP 402 directly.
    let first_chunk = match upstream_stream.next().await {
        Some(Ok(bytes)) => {
            tracker.feed_bytes(&bytes);
            let model_name = tracker.model_or_default();
            let cur_cost = state.pricing.calculate_cost(&model_name, tracker.usage);
            let delta = (cur_cost - last_recorded_cost).max(0.0);
            last_recorded_cost = cur_cost;
            let new_total = state.add_session_spend(&session_id, delta);
            if new_total > budget {
                drop(upstream_stream);
                return emit_budget_halt_response(
                    &state,
                    &session_id,
                    provider,
                    tracker.model.clone(),
                    new_total,
                    budget,
                )
                .await;
            }
            Some(bytes)
        }
        Some(Err(err)) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": {
                        "type": "upstream_stream_error",
                        "message": err.to_string()
                    }
                })),
            )
                .into_response();
        }
        None => None,
    };

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    let state_clone = state.clone();
    let session_clone = session_id.clone();

    tokio::spawn(async move {
        if let Some(chunk) = first_chunk {
            if tx.send(Ok(chunk)).await.is_err() {
                return;
            }
        }

        let mut halted = false;
        while let Some(item) = upstream_stream.next().await {
            if state_clone.is_killed() {
                let err_frame = format!(
                    "event: error\ndata: {}\n\n",
                    json!({
                        "error": {
                            "type": "kill_switch_active",
                            "code": "KILL_ALL",
                            "message": "Stream terminated by LEASH KILL ALL"
                        }
                    })
                );
                let _ = tx.send(Ok(Bytes::from(err_frame))).await;
                halted = true;
                break;
            }

            match item {
                Ok(chunk) => {
                    tracker.feed_bytes(&chunk);
                    let model_name = tracker.model_or_default();
                    let cur_cost = state_clone.pricing.calculate_cost(&model_name, tracker.usage);
                    let delta = (cur_cost - last_recorded_cost).max(0.0);
                    last_recorded_cost = cur_cost;
                    let new_total = state_clone.add_session_spend(&session_clone, delta);

                    if new_total > budget {
                        // Drop upstream stream immediately and notify client + telemetry
                        drop(upstream_stream);
                        emit_budget_halt_event(
                            &state_clone,
                            &session_clone,
                            provider,
                            tracker.model.clone(),
                            new_total,
                            budget,
                        )
                        .await;
                        let err_frame = format!(
                            "event: error\ndata: {}\n\n",
                            json!({
                                "error": {
                                    "type": "budget_exceeded",
                                    "code": "BUDGET_HALT",
                                    "message": format!(
                                        "Session spend ${:.4} exceeded budget ${:.4}",
                                        new_total, budget
                                    ),
                                    "spent_usd": new_total,
                                    "budget_usd": budget,
                                    "session_id": session_clone,
                                }
                            })
                        );
                        let _ = tx.send(Ok(Bytes::from(err_frame))).await;
                        halted = true;
                        break;
                    }

                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    tracing::warn!("upstream SSE error: {}", err);
                    break;
                }
            }
        }

        if !halted {
            let model_name = tracker.model_or_default();
            let total_cost = state_clone.pricing.calculate_cost(&model_name, tracker.usage);
            let mut ev = RecordedEvent::new(&session_clone, EventType::LlmResponse);
            ev.provider = Some(provider.as_str().to_string());
            ev.model = tracker.model.or(initial_model);
            ev.action = "allow".to_string();
            ev.status = status.as_u16().to_string();
            ev.latency_ms = start.elapsed().as_millis() as u64;
            ev.input_tokens = tracker.usage.input_tokens;
            ev.output_tokens = tracker.usage.output_tokens;
            ev.cache_read_tokens = tracker.usage.cache_read_tokens;
            ev.cost_usd = total_cost;
            ev.payload = json!({
                "streaming": true,
                "status_code": status.as_u16(),
                "usage": tracker.usage,
            });
            state_clone.emit_event(ev).await;
        }
    });

    let mut builder = Response::builder().status(status);
    for (name, value) in &resp_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(lower.as_str(), "transfer-encoding" | "connection" | "content-length") {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    builder
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[allow(clippy::too_many_arguments)]
async fn handle_json_response(
    state: Arc<AppState>,
    provider: LlmProvider,
    session_id: String,
    initial_model: Option<String>,
    start: Instant,
    status: StatusCode,
    resp_headers: reqwest::header::HeaderMap,
    upstream_resp: reqwest::Response,
) -> Response {
    let body_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": { "type": "upstream_read_error", "message": err.to_string() }
                })),
            )
                .into_response();
        }
    };

    let mut tracker = SseUsageTracker::new(provider, initial_model.clone());
    if let Ok(val) = serde_json::from_slice::<Value>(&body_bytes) {
        tracker.extract_from_json(&val);
    }

    let model_name = tracker.model_or_default();
    let cost_usd = state.pricing.calculate_cost(&model_name, tracker.usage);
    let new_total = state.add_session_spend(&session_id, cost_usd);
    let budget = state.config.budget.max_cost_per_run;

    let mut ev = RecordedEvent::new(&session_id, EventType::LlmResponse);
    ev.provider = Some(provider.as_str().to_string());
    ev.model = tracker.model.clone().or(initial_model);
    ev.action = "allow".to_string();
    ev.status = status.as_u16().to_string();
    ev.latency_ms = start.elapsed().as_millis() as u64;
    ev.input_tokens = tracker.usage.input_tokens;
    ev.output_tokens = tracker.usage.output_tokens;
    ev.cache_read_tokens = tracker.usage.cache_read_tokens;
    ev.cost_usd = cost_usd;
    ev.payload = json!({
        "streaming": false,
        "status_code": status.as_u16(),
        "usage": tracker.usage,
    });
    state.emit_event(ev).await;

    if new_total > budget {
        return emit_budget_halt_response(
            &state,
            &session_id,
            provider,
            tracker.model,
            new_total,
            budget,
        )
        .await;
    }

    let mut builder = Response::builder().status(status);
    for (name, value) in &resp_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(lower.as_str(), "transfer-encoding" | "connection" | "content-length") {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    builder
        .body(Body::from(body_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn emit_budget_halt_event(
    state: &AppState,
    session_id: &str,
    provider: LlmProvider,
    model: Option<String>,
    spent_usd: f64,
    budget_usd: f64,
) {
    let mut ev = RecordedEvent::new(session_id, EventType::BudgetHalt);
    ev.provider = Some(provider.as_str().to_string());
    ev.model = model;
    ev.action = "deny".to_string();
    ev.status = "budget_halted".to_string();
    ev.payload = json!({
        "code": "BUDGET_HALT",
        "spent_usd": spent_usd,
        "budget_usd": budget_usd,
    });
    state.emit_event(ev).await;
    let _ = state
        .store
        .update_session_status(session_id.to_string(), "budget_halted".to_string())
        .await;
}

async fn emit_budget_halt_response(
    state: &AppState,
    session_id: &str,
    provider: LlmProvider,
    model: Option<String>,
    spent_usd: f64,
    budget_usd: f64,
) -> Response {
    emit_budget_halt_event(state, session_id, provider, model, spent_usd, budget_usd).await;
    (
        StatusCode::PAYMENT_REQUIRED,
        Json(json!({
            "error": {
                "type": "budget_exceeded",
                "code": "BUDGET_HALT",
                "message": format!(
                    "LEASH Hard Budget Circuit Breaker: session spend ${:.4} exceeded limit ${:.4}",
                    spent_usd, budget_usd
                ),
                "spent_usd": spent_usd,
                "budget_usd": budget_usd,
                "session_id": session_id,
            }
        })),
    )
        .into_response()
}

fn extract_model_from_path(provider: LlmProvider, path: &str) -> Option<String> {
    if provider == LlmProvider::Gemini {
        // e.g. v1beta/models/gemini-2.5-pro:streamGenerateContent
        if let Some(idx) = path.find("models/") {
            let after = &path[idx + "models/".len()..];
            let model = after.split(':').next().unwrap_or(after);
            if !model.is_empty() {
                return Some(model.to_string());
            }
        }
    }
    None
}

/// Ensure OpenAI streaming `/chat/completions` requests include token usage in the final SSE chunk.
fn maybe_inject_openai_stream_usage(provider: LlmProvider, path: &str, body: &mut Value) -> bool {
    if provider != LlmProvider::OpenAi || !path.contains("chat/completions") {
        return false;
    }
    let Some(obj) = body.as_object_mut() else {
        return false;
    };
    let is_streaming = obj.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    if !is_streaming {
        return false;
    }
    match obj.get_mut("stream_options") {
        Some(Value::Object(opts)) => {
            if opts.contains_key("include_usage") {
                false
            } else {
                opts.insert("include_usage".to_string(), Value::Bool(true));
                true
            }
        }
        None => {
            obj.insert("stream_options".to_string(), json!({ "include_usage": true }));
            true
        }
        _ => false,
    }
}

/// Incremental SSE parser extracting model ID and token counts across Anthropic, OpenAI, and Gemini.
pub struct SseUsageTracker {
    provider: LlmProvider,
    pub model: Option<String>,
    pub usage: TokenUsage,
    line_buffer: String,
}

impl SseUsageTracker {
    pub fn new(provider: LlmProvider, initial_model: Option<String>) -> Self {
        Self {
            provider,
            model: initial_model,
            usage: TokenUsage::default(),
            line_buffer: String::new(),
        }
    }

    pub fn model_or_default(&self) -> String {
        self.model.clone().unwrap_or_else(|| match self.provider {
            LlmProvider::Anthropic => "claude-sonnet-4-5".to_string(),
            LlmProvider::OpenAi => "gpt-4o".to_string(),
            LlmProvider::Gemini => "gemini-2.5-pro".to_string(),
        })
    }

    pub fn feed_bytes(&mut self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        self.line_buffer.push_str(&text);

        while let Some(pos) = self.line_buffer.find('\n') {
            let line = self.line_buffer[..pos].trim_end_matches('\r').to_string();
            self.line_buffer.drain(..=pos);
            if let Some(data) = line.strip_prefix("data:") {
                let payload = data.trim();
                if payload.is_empty() || payload == "[DONE]" {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<Value>(payload) {
                    self.extract_from_json(&val);
                }
            }
        }
    }

    pub fn extract_from_json(&mut self, val: &Value) {
        // Common model fields
        if let Some(m) = val.get("model").and_then(|v| v.as_str()) {
            self.model = Some(m.to_string());
        } else if let Some(m) = val.get("modelVersion").and_then(|v| v.as_str()) {
            self.model = Some(m.to_string());
        } else if let Some(m) = val
            .get("message")
            .and_then(|msg| msg.get("model"))
            .and_then(|v| v.as_str())
        {
            self.model = Some(m.to_string());
        }

        // Anthropic SSE `message_start` -> message.usage
        if let Some(u) = val.get("message").and_then(|m| m.get("usage")) {
            self.apply_usage_obj(u);
        }

        // Anthropic `message_delta` or non-streaming `usage`, OpenAI `usage`
        if let Some(u) = val.get("usage") {
            self.apply_usage_obj(u);
        }

        // OpenAI Responses API `response.usage`
        if let Some(u) = val.get("response").and_then(|r| r.get("usage")) {
            self.apply_usage_obj(u);
        }

        // Gemini `usageMetadata`
        if let Some(u) = val.get("usageMetadata") {
            if let Some(v) = u.get("promptTokenCount").and_then(|v| v.as_u64()) {
                self.usage.input_tokens = self.usage.input_tokens.max(v);
            }
            if let Some(v) = u.get("candidatesTokenCount").and_then(|v| v.as_u64()) {
                self.usage.output_tokens = self.usage.output_tokens.max(v);
            }
            if let Some(v) = u.get("cachedContentTokenCount").and_then(|v| v.as_u64()) {
                self.usage.cache_read_tokens = self.usage.cache_read_tokens.max(v);
            }
        }
    }

    fn apply_usage_obj(&mut self, u: &Value) {
        if let Some(v) = u
            .get("input_tokens")
            .or_else(|| u.get("prompt_tokens"))
            .and_then(|v| v.as_u64())
        {
            self.usage.input_tokens = self.usage.input_tokens.max(v);
        }
        if let Some(v) = u
            .get("output_tokens")
            .or_else(|| u.get("completion_tokens"))
            .and_then(|v| v.as_u64())
        {
            self.usage.output_tokens = self.usage.output_tokens.max(v);
        }
        if let Some(v) = u
            .get("cache_read_input_tokens")
            .or_else(|| {
                u.get("prompt_tokens_details")
                    .and_then(|d| d.get("cached_tokens"))
            })
            .or_else(|| {
                u.get("input_tokens_details")
                    .and_then(|d| d.get("cached_tokens"))
            })
            .and_then(|v| v.as_u64())
        {
            self.usage.cache_read_tokens = self.usage.cache_read_tokens.max(v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_openai_stream_usage_when_missing() {
        let mut body = json!({
            "model": "gpt-4o",
            "stream": true,
            "messages": [{"role": "user", "content": "hi"}]
        });
        assert!(maybe_inject_openai_stream_usage(
            LlmProvider::OpenAi,
            "v1/chat/completions",
            &mut body
        ));
        assert_eq!(body["stream_options"]["include_usage"], true);

        // Non-streaming is untouched
        let mut non_stream = json!({ "model": "gpt-4o", "stream": false });
        assert!(!maybe_inject_openai_stream_usage(
            LlmProvider::OpenAi,
            "v1/chat/completions",
            &mut non_stream
        ));
    }
}
