use crate::intercept::{evaluate_mcp_tool_call, jsonrpc_error, ToolInterceptVerdict};
use crate::security::{session_id_from_headers, validate_origin_and_host};
use crate::state::AppState;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use futures::StreamExt;
use leash_core::{CallStatus, EventType, RecordedEvent};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;
use tokio_stream::wrappers::ReceiverStream;

/// Dual-era Streamable HTTP MCP proxy (`/mcp`):
/// - Supports MCP `2026-07-28` (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, stateless POST JSON/SSE)
/// - Supports Legacy MCP `2025-03-26` / `2025-11-25` (`Mcp-Session-Id`, `Last-Event-Id`, GET SSE, DELETE)
pub async fn handle_mcp_http(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    if let Err(forbidden) = validate_origin_and_host(&headers, &state.config) {
        return forbidden.into_response();
    }

    if state.is_killed() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(jsonrpc_error(
                Value::Null,
                -32099,
                "LEASH Emergency KILL ALL switch is active",
                json!({ "code": "KILL_ALL" }),
            )),
        )
            .into_response();
    }

    let session_id = session_id_from_headers(&headers);
    state.register_session(&session_id);

    let protocol_version = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("2026-07-28")
        .to_string();

    // Forward GET / DELETE directly (Legacy 2025-03-26 / 2025-11-25 SSE listen & session teardown)
    if method != Method::POST {
        return forward_mcp_passthrough(&state, method, &headers, raw_body).await;
    }

    let start = Instant::now();
    let mut rpc_body: Value = match serde_json::from_slice(&raw_body) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_error(
                    Value::Null,
                    -32700,
                    format!("Invalid JSON-RPC payload: {}", err),
                    Value::Null,
                )),
            )
                .into_response();
        }
    };

    let req_id = rpc_body.get("id").cloned().unwrap_or(Value::Null);
    let rpc_method = rpc_body
        .get("method")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            headers
                .get("mcp-method")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    let mut tracked_tool: Option<(String, String)> = None;

    if rpc_method == "tools/call" {
        let tool_name = rpc_body
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| {
                headers
                    .get("mcp-name")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "unknown_tool".to_string());

        let raw_args = rpc_body
            .get("params")
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));

        match evaluate_mcp_tool_call(
            &state,
            &session_id,
            &format!("mcp-http/{}", protocol_version),
            &tool_name,
            raw_args,
        )
        .await
        {
            ToolInterceptVerdict::Blocked {
                code,
                message,
                data,
            } => {
                return (
                    StatusCode::OK,
                    Json(jsonrpc_error(req_id, code, message, data)),
                )
                    .into_response();
            }
            ToolInterceptVerdict::Proceed {
                arguments,
                args_hash,
                ..
            } => {
                if let Some(params) = rpc_body.get_mut("params").and_then(|p| p.as_object_mut()) {
                    params.insert("arguments".to_string(), arguments);
                }
                tracked_tool = Some((tool_name, args_hash));
            }
        }
    }

    // Forward to upstream MCP server
    let forward_bytes = serde_json::to_vec(&rpc_body).unwrap_or_else(|_| raw_body.to_vec());
    let mut req_builder = state
        .http_client
        .post(&state.config.upstreams.mcp)
        .header("content-type", "application/json");

    // Preserve dual-era MCP headers
    for hdr_name in [
        "mcp-protocol-version",
        "mcp-method",
        "mcp-name",
        "mcp-session-id",
        "last-event-id",
        "accept",
        "authorization",
    ] {
        if let Some(val) = headers.get(hdr_name) {
            req_builder = req_builder.header(hdr_name, val.as_bytes());
        }
    }

    let upstream_resp = match req_builder.body(forward_bytes).send().await {
        Ok(resp) => resp,
        Err(err) => {
            if let Some((ref tool_name, ref args_hash)) = tracked_tool {
                state
                    .loop_detector
                    .record_outcome(&session_id, tool_name, args_hash, CallStatus::Error);
            }
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    req_id,
                    -32010,
                    format!("Upstream MCP server unreachable: {}", err),
                    json!({ "upstream": state.config.upstreams.mcp }),
                )),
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
        // Request-scoped SSE response (MCP 2026-07-28 & 2025-03-26 Streamable HTTP)
        let mut upstream_stream = upstream_resp.bytes_stream();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);
        let state_clone = state.clone();
        let session_clone = session_id.clone();

        tokio::spawn(async move {
            let mut blocked_injection = false;
            while let Some(item) = upstream_stream.next().await {
                match item {
                    Ok(chunk) => {
                        let text = String::from_utf8_lossy(&chunk);
                        let scan = state_clone.firewall.scan_inbound_injection(&text);
                        if scan.blocked {
                            blocked_injection = true;
                            let tool_name = tracked_tool.as_ref().map(|(t, _)| t.clone());
                            let mut ev =
                                RecordedEvent::new(&session_clone, EventType::InjectionBlocked);
                            ev.tool_name = tool_name;
                            ev.action = "deny".to_string();
                            ev.status = "blocked".to_string();
                            ev.latency_ms = start.elapsed().as_millis() as u64;
                            ev.payload = json!({
                                "transport": "mcp-http-sse",
                                "findings": scan.findings,
                            });
                            state_clone.emit_event(ev).await;

                            let err_json = jsonrpc_error(
                                req_id.clone(),
                                -32004,
                                "LEASH Prompt-Injection Firewall blocked untrusted MCP tool response",
                                json!({ "code": "INJECTION_BLOCKED", "findings": scan.findings }),
                            );
                            let frame = format!("event: message\ndata: {}\n\n", err_json);
                            let _ = tx.send(Ok(Bytes::from(frame))).await;
                            break;
                        }
                        if tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if !blocked_injection {
                if let Some((ref tool_name, ref args_hash)) = tracked_tool {
                    state_clone.loop_detector.record_outcome(
                        &session_clone,
                        tool_name,
                        args_hash,
                        CallStatus::Ok,
                    );
                    let mut ev = RecordedEvent::new(&session_clone, EventType::McpToolResult);
                    ev.tool_name = Some(tool_name.clone());
                    ev.action = "allow".to_string();
                    ev.status = "ok".to_string();
                    ev.latency_ms = start.elapsed().as_millis() as u64;
                    ev.payload = json!({ "streaming": true });
                    state_clone.emit_event(ev).await;
                }
            }
        });

        let mut builder = Response::builder().status(status);
        copy_mcp_response_headers(&mut builder, &resp_headers);
        return builder
            .body(Body::from_stream(ReceiverStream::new(rx)))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    // Standard JSON response
    let resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(jsonrpc_error(
                    req_id,
                    -32011,
                    format!("Failed to read upstream MCP response: {}", err),
                    Value::Null,
                )),
            )
                .into_response();
        }
    };

    let resp_text = String::from_utf8_lossy(&resp_bytes);

    // Inbound Prompt-Injection Firewall check
    let scan = state.firewall.scan_inbound_injection(&resp_text);
    if scan.blocked {
        let mut ev = RecordedEvent::new(&session_id, EventType::InjectionBlocked);
        ev.tool_name = tracked_tool.as_ref().map(|(t, _)| t.clone());
        ev.action = "deny".to_string();
        ev.status = "blocked".to_string();
        ev.latency_ms = start.elapsed().as_millis() as u64;
        ev.payload = json!({
            "transport": format!("mcp-http/{}", protocol_version),
            "findings": scan.findings,
        });
        state.emit_event(ev).await;

        if let Some((ref tool_name, ref args_hash)) = tracked_tool {
            state
                .loop_detector
                .record_outcome(&session_id, tool_name, args_hash, CallStatus::Error);
        }

        return (
            StatusCode::OK,
            Json(jsonrpc_error(
                req_id,
                -32004,
                "LEASH Prompt-Injection Firewall blocked untrusted MCP tool response",
                json!({ "code": "INJECTION_BLOCKED", "findings": scan.findings }),
            )),
        )
            .into_response();
    }

    if let Some((ref tool_name, ref args_hash)) = tracked_tool {
        let is_error = serde_json::from_slice::<Value>(&resp_bytes)
            .map(|v| {
                v.get("error").is_some()
                    || v.get("result")
                        .and_then(|r| r.get("isError"))
                        .and_then(|b| b.as_bool())
                        .unwrap_or(false)
            })
            .unwrap_or(false);

        state.loop_detector.record_outcome(
            &session_id,
            tool_name,
            args_hash,
            if is_error {
                CallStatus::Error
            } else {
                CallStatus::Ok
            },
        );

        let mut ev = RecordedEvent::new(&session_id, EventType::McpToolResult);
        ev.tool_name = Some(tool_name.clone());
        ev.action = "allow".to_string();
        ev.status = if is_error { "error" } else { "ok" }.to_string();
        ev.latency_ms = start.elapsed().as_millis() as u64;
        ev.payload = serde_json::from_slice::<Value>(&resp_bytes)
            .unwrap_or_else(|_| json!({ "raw": resp_text }));
        state.emit_event(ev).await;
    }

    let mut builder = Response::builder().status(status);
    copy_mcp_response_headers(&mut builder, &resp_headers);
    builder
        .body(Body::from(resp_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn forward_mcp_passthrough(
    state: &AppState,
    method: Method,
    headers: &HeaderMap,
    raw_body: Bytes,
) -> Response {
    let req_method =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut req_builder = state
        .http_client
        .request(req_method, &state.config.upstreams.mcp);

    for hdr_name in [
        "mcp-protocol-version",
        "mcp-session-id",
        "last-event-id",
        "accept",
        "authorization",
    ] {
        if let Some(val) = headers.get(hdr_name) {
            req_builder = req_builder.header(hdr_name, val.as_bytes());
        }
    }

    let upstream_resp = match req_builder.body(raw_body.to_vec()).send().await {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": format!("MCP upstream unreachable: {}", err) })),
            )
                .into_response();
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let resp_headers = upstream_resp.headers().clone();
    let stream = upstream_resp.bytes_stream();

    let mut builder = Response::builder().status(status);
    copy_mcp_response_headers(&mut builder, &resp_headers);
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn copy_mcp_response_headers(
    builder: &mut axum::http::response::Builder,
    resp_headers: &reqwest::header::HeaderMap,
) {
    for (name, value) in resp_headers {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(lower.as_str(), "transfer-encoding" | "connection" | "content-length") {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            *builder = std::mem::take(builder).header(hn, hv);
        }
    }
}
