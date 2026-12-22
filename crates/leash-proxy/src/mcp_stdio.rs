use crate::intercept::{evaluate_mcp_tool_call, jsonrpc_error, ToolInterceptVerdict};
use crate::state::AppState;
use anyhow::{Context, Result};
use leash_core::{CallStatus, EventType, RecordedEvent};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
struct PendingCallMeta {
    tool_name: String,
    args_hash: String,
    started_at: Instant,
}

/// Spawn a child MCP server and transparently intercept newline-delimited JSON-RPC 2.0
/// over `stdin`/`stdout` while leaving `stderr` completely untouched.
pub async fn wrap_stdio_command(
    state: Arc<AppState>,
    session_id: String,
    program: &str,
    args: &[String],
) -> Result<i32> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to spawn wrapped MCP command '{}'", program))?;

    let child_stdin = child.stdin.take().context("child stdin not captured")?;
    let child_stdout = child.stdout.take().context("child stdout not captured")?;

    let parent_stdin = tokio::io::stdin();
    let parent_stdout = tokio::io::stdout();

    run_stdio_bridge(
        state,
        session_id,
        parent_stdin,
        parent_stdout,
        child_stdin,
        child_stdout,
    )
    .await?;

    let status = child.wait().await?;
    Ok(status.code().unwrap_or(0))
}

/// Generic bidirectional JSON-RPC 2.0 stdio bridge (testable with duplex streams).
pub async fn run_stdio_bridge<PR, PW, CW, CR>(
    state: Arc<AppState>,
    session_id: String,
    parent_in: PR,
    parent_out: PW,
    mut child_in: CW,
    child_out: CR,
) -> Result<()>
where
    PR: AsyncRead + Unpin + Send + 'static,
    PW: AsyncWrite + Unpin + Send + 'static,
    CW: AsyncWrite + Unpin + Send + 'static,
    CR: AsyncRead + Unpin + Send + 'static,
{
    let pending_calls: Arc<Mutex<HashMap<String, PendingCallMeta>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let parent_out = Arc::new(Mutex::new(parent_out));

    // Task A: parent stdin -> LEASH interception -> child stdin
    let state_in = state.clone();
    let session_in = session_id.clone();
    let pending_in = pending_calls.clone();
    let parent_out_err = parent_out.clone();

    let in_task = tokio::spawn(async move {
        let mut reader = BufReader::new(parent_in);
        let mut line = String::new();
        loop {
            line.clear();
            let n = match reader.read_line(&mut line).await {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let mut msg: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(_) => {
                    let _ = child_in.write_all(line.as_bytes()).await;
                    let _ = child_in.flush().await;
                    continue;
                }
            };

            let method = msg
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            if method == "tools/call" {
                let req_id = msg.get("id").cloned().unwrap_or(Value::Null);
                let tool_name = msg
                    .get("params")
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown_tool")
                    .to_string();
                let raw_args = msg
                    .get("params")
                    .and_then(|p| p.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                match evaluate_mcp_tool_call(&state_in, &session_in, "mcp-stdio", &tool_name, raw_args)
                    .await
                {
                    ToolInterceptVerdict::Blocked {
                        code,
                        message,
                        data,
                    } => {
                        let err_resp = jsonrpc_error(req_id, code, message, data);
                        let mut out_line = serde_json::to_string(&err_resp).unwrap_or_default();
                        out_line.push('\n');
                        let mut out = parent_out_err.lock().await;
                        let _ = out.write_all(out_line.as_bytes()).await;
                        let _ = out.flush().await;
                        continue;
                    }
                    ToolInterceptVerdict::Proceed {
                        arguments,
                        args_hash,
                        ..
                    } => {
                        if let Some(params) = msg.get_mut("params").and_then(|p| p.as_object_mut())
                        {
                            params.insert("arguments".to_string(), arguments);
                        }
                        if !req_id.is_null() {
                            let id_key = req_id.to_string();
                            pending_in.lock().await.insert(
                                id_key,
                                PendingCallMeta {
                                    tool_name,
                                    args_hash,
                                    started_at: Instant::now(),
                                },
                            );
                        }
                        let mut forward_line = serde_json::to_string(&msg).unwrap_or_default();
                        forward_line.push('\n');
                        if child_in.write_all(forward_line.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = child_in.flush().await;
                        continue;
                    }
                }
            }

            if child_in.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            let _ = child_in.flush().await;
        }
        let _ = child_in.shutdown().await;
    });

    // Task B: child stdout -> Prompt-Injection Firewall -> parent stdout
    let state_out = state.clone();
    let session_out = session_id.clone();
    let pending_out = pending_calls.clone();
    let parent_out_main = parent_out.clone();

    let out_task = tokio::spawn(async move {
        let mut reader = BufReader::new(child_out);
        let mut line = String::new();
        loop {
            line.clear();
            let n = match reader.read_line(&mut line).await {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let parsed = serde_json::from_str::<Value>(trimmed).ok();
            let req_id = parsed
                .as_ref()
                .and_then(|v| v.get("id").cloned())
                .unwrap_or(Value::Null);
            let meta = if !req_id.is_null() {
                pending_out.lock().await.remove(&req_id.to_string())
            } else {
                None
            };

            let scan = state_out.firewall.scan_inbound_injection(trimmed);
            if scan.blocked {
                let mut ev = RecordedEvent::new(&session_out, EventType::InjectionBlocked);
                ev.tool_name = meta.as_ref().map(|m| m.tool_name.clone());
                ev.action = "deny".to_string();
                ev.status = "blocked".to_string();
                ev.latency_ms = meta
                    .as_ref()
                    .map(|m| m.started_at.elapsed().as_millis() as u64)
                    .unwrap_or(0);
                ev.payload = json!({
                    "transport": "mcp-stdio",
                    "findings": scan.findings,
                });
                state_out.emit_event(ev).await;

                if let Some(ref m) = meta {
                    state_out.loop_detector.record_outcome(
                        &session_out,
                        &m.tool_name,
                        &m.args_hash,
                        CallStatus::Error,
                    );
                }

                let err_resp = jsonrpc_error(
                    req_id,
                    -32004,
                    "LEASH Prompt-Injection Firewall blocked untrusted MCP tool response",
                    json!({ "code": "INJECTION_BLOCKED", "findings": scan.findings }),
                );
                let mut blocked_line = serde_json::to_string(&err_resp).unwrap_or_default();
                blocked_line.push('\n');
                let mut out = parent_out_main.lock().await;
                if out.write_all(blocked_line.as_bytes()).await.is_err() {
                    break;
                }
                let _ = out.flush().await;
                continue;
            }

            if let Some(m) = meta {
                let is_err = parsed
                    .as_ref()
                    .map(|v| {
                        v.get("error").is_some()
                            || v.get("result")
                                .and_then(|r| r.get("isError"))
                                .and_then(|b| b.as_bool())
                                .unwrap_or(false)
                    })
                    .unwrap_or(false);
                state_out.loop_detector.record_outcome(
                    &session_out,
                    &m.tool_name,
                    &m.args_hash,
                    if is_err {
                        CallStatus::Error
                    } else {
                        CallStatus::Ok
                    },
                );

                let mut ev = RecordedEvent::new(&session_out, EventType::McpToolResult);
                ev.tool_name = Some(m.tool_name);
                ev.action = "allow".to_string();
                ev.status = if is_err { "error" } else { "ok" }.to_string();
                ev.latency_ms = m.started_at.elapsed().as_millis() as u64;
                ev.payload = parsed.unwrap_or_else(|| json!({ "raw": trimmed }));
                state_out.emit_event(ev).await;
            }

            let mut out = parent_out_main.lock().await;
            if out.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            let _ = out.flush().await;
        }
    });

    let _ = tokio::join!(in_task, out_task);
    Ok(())
}
