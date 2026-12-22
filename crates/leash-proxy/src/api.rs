use crate::security::validate_origin_and_host;
use crate::state::{AppState, DashboardSnapshot, WsMessage};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use leash_core::{export_session_html, EventType, InterceptResolution, RecordedEvent};
use serde_json::json;
use std::sync::Arc;

pub async fn ws_telemetry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(forbidden) = validate_origin_and_host(&headers, &state.config) {
        return forbidden.into_response();
    }
    ws.on_upgrade(move |socket| handle_ws(socket, state))
}

async fn handle_ws(mut socket: WebSocket, state: Arc<AppState>) {
    let mut rx = state.ws_tx.subscribe();

    // Send initial snapshot immediately upon WebSocket connect
    let recent_events = state.store.recent_events(150).await.unwrap_or_default();
    let snapshot = WsMessage::Snapshot(DashboardSnapshot {
        status: state.status(),
        recent_events,
        pending_intercepts: state.hitl.list_pending(),
    });
    if let Ok(txt) = serde_json::to_string(&snapshot) {
        if socket.send(Message::Text(txt.into())).await.is_err() {
            return;
        }
    }

    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(ws_msg) => {
                        if let Ok(txt) = serde_json::to_string(&ws_msg) {
                            if socket.send(Message::Text(txt.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

pub async fn get_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.status())
}

pub async fn list_sessions(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.store.list_sessions(100).await {
        Ok(sessions) => (StatusCode::OK, Json(json!({ "sessions": sessions }))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_session_events(
    State(state): State<Arc<AppState>>,
    Path(session_id): Path<String>,
) -> impl IntoResponse {
    match state.store.get_session_events(session_id).await {
        Ok(events) => (StatusCode::OK, Json(json!({ "events": events }))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn export_session_replay(
    State(state): State<Arc<AppState>>,
    Path(session_id): Path<String>,
) -> Response {
    let session = match state.store.get_session(session_id.clone()).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("Session '{}' not found", session_id) })),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    let events = state
        .store
        .get_session_events(session_id.clone())
        .await
        .unwrap_or_default();
    let html = export_session_html(&session, &events);
    let safe_filename: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"leash-replay-{}.html\"", safe_filename),
        )
        .body(axum::body::Body::from(html))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub async fn list_intercepts(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(json!({ "intercepts": state.hitl.list_pending() }))
}

pub async fn resolve_intercept(
    State(state): State<Arc<AppState>>,
    Path(intercept_id): Path<String>,
    Json(resolution): Json<InterceptResolution>,
) -> impl IntoResponse {
    match state.hitl.resolve(&intercept_id, resolution) {
        Ok(info) => (
            StatusCode::OK,
            Json(json!({
                "resolved": true,
                "intercept_id": info.intercept_id,
                "tool_name": info.tool_name,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "resolved": false,
                "error": err.to_string(),
            })),
        )
            .into_response(),
    }
}

pub async fn kill_all(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.trigger_kill_all();
    let mut ev = RecordedEvent::new("system", EventType::KillAll);
    ev.action = "deny".to_string();
    ev.status = "killed".to_string();
    ev.payload = json!({
        "reason": "Global KILL ALL emergency switch triggered via API"
    });
    state.emit_event(ev).await;
    Json(json!({
        "killed": true,
        "status": state.status(),
    }))
}

pub async fn reset_kill(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.reset_kill_switch();
    let _ = state.ws_tx.send(WsMessage::StatusUpdate(state.status()));
    Json(json!({
        "killed": false,
        "status": state.status(),
    }))
}
