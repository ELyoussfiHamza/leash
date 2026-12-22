use crate::hitl::HitlOutcome;
use crate::state::AppState;
use chrono::Utc;
use leash_core::{
    EventType, LoopAction, LoopVerdict, PendingInterceptInfo, PolicyAction, RecordedEvent,
};
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Debug)]
pub enum ToolInterceptVerdict {
    Proceed {
        arguments: Value,
        args_hash: String,
        redacted: bool,
        edited: bool,
    },
    Blocked {
        code: i64,
        message: String,
        data: Value,
    },
}

/// Shared MCP `tools/call` interception pipeline used by BOTH Streamable HTTP (`/mcp`)
/// and stdio wrapper (`leash wrap`).
pub async fn evaluate_mcp_tool_call(
    state: &AppState,
    session_id: &str,
    transport: &str,
    tool_name: &str,
    raw_arguments: Value,
) -> ToolInterceptVerdict {
    if state.is_killed() {
        return ToolInterceptVerdict::Blocked {
            code: -32099,
            message: "LEASH Emergency KILL ALL switch is active".to_string(),
            data: json!({ "code": "KILL_ALL" }),
        };
    }

    // 1. Outbound Secret Redaction Firewall
    let mut arguments = raw_arguments;
    let mut redacted = false;
    let serialized_before = serde_json::to_string(&arguments).unwrap_or_default();
    let redaction = state.firewall.redact_outbound(&serialized_before);
    if redaction.had_secrets() {
        redacted = true;
        if let Ok(parsed) = serde_json::from_str::<Value>(&redaction.redacted_text) {
            arguments = parsed;
        }
        let mut ev = RecordedEvent::new(session_id, EventType::SecretRedacted);
        ev.tool_name = Some(tool_name.to_string());
        ev.action = "redact".to_string();
        ev.status = "redacted".to_string();
        ev.payload = json!({
            "transport": transport,
            "tool": tool_name,
            "findings": redaction.findings,
        });
        state.emit_event(ev).await;
    }

    let serialized_args = serde_json::to_string(&arguments).unwrap_or_default();

    // 2. Loop Killer Circuit Breaker
    let args_hash = match state
        .loop_detector
        .check_and_record(session_id, tool_name, &arguments)
    {
        LoopVerdict::Allow { args_hash } => args_hash,
        LoopVerdict::LoopDetected {
            args_hash,
            repeat_count,
            reason,
        } => {
            let mut ev = RecordedEvent::new(session_id, EventType::LoopDetected);
            ev.tool_name = Some(tool_name.to_string());
            ev.action = match state.config.loop_detector.action {
                LoopAction::Block => "deny".to_string(),
                LoopAction::RequireApproval => "require_approval".to_string(),
            };
            ev.status = "frozen".to_string();
            ev.payload = json!({
                "transport": transport,
                "tool": tool_name,
                "repeat_count": repeat_count,
                "args_hash": args_hash,
                "reason": reason,
                "arguments": arguments,
            });
            state.emit_event(ev).await;

            match state.config.loop_detector.action {
                LoopAction::Block => {
                    return ToolInterceptVerdict::Blocked {
                        code: -32003,
                        message: format!("LEASH Loop Circuit Breaker triggered: {}", reason),
                        data: json!({
                            "code": "LOOP_DETECTED",
                            "repeat_count": repeat_count,
                            "args_hash": args_hash,
                        }),
                    };
                }
                LoopAction::RequireApproval => {
                    let intercept_id = uuid::Uuid::new_v4().to_string();
                    let timeout_secs = state.config.server.hitl_timeout_secs;
                    let info = PendingInterceptInfo {
                        intercept_id: intercept_id.clone(),
                        session_id: session_id.to_string(),
                        transport: transport.to_string(),
                        tool_name: tool_name.to_string(),
                        arguments: arguments.clone(),
                        rule_name: "loop-circuit-breaker".to_string(),
                        reason: reason.clone(),
                        timeout_secs,
                        created_at: Utc::now(),
                    };
                    let mut pend_ev = RecordedEvent::new(session_id, EventType::InterceptPending);
                    pend_ev.tool_name = Some(tool_name.to_string());
                    pend_ev.action = "require_approval".to_string();
                    pend_ev.status = "pending".to_string();
                    pend_ev.payload = serde_json::to_value(&info).unwrap_or(Value::Null);
                    state.emit_event(pend_ev).await;

                    match state
                        .hitl
                        .request_approval(info, &state.ws_tx, Duration::from_secs(timeout_secs))
                        .await
                    {
                        HitlOutcome::Allowed => {
                            state.loop_detector.reset_session(session_id);
                            emit_intercept_resolved(state, session_id, tool_name, &intercept_id, "allow", false).await;
                            args_hash
                        }
                        HitlOutcome::Edited(edited) => {
                            state.loop_detector.reset_session(session_id);
                            emit_intercept_resolved(state, session_id, tool_name, &intercept_id, "edit", false).await;
                            arguments = edited;
                            args_hash
                        }
                        HitlOutcome::Denied { reason, timed_out } => {
                            emit_intercept_resolved(state, session_id, tool_name, &intercept_id, "deny", timed_out).await;
                            return ToolInterceptVerdict::Blocked {
                                code: -32003,
                                message: format!("LEASH Loop Intercept Denied: {}", reason),
                                data: json!({
                                    "code": "LOOP_DETECTED",
                                    "intercept_id": intercept_id,
                                    "timed_out": timed_out,
                                }),
                            };
                        }
                    }
                }
            }
        }
    };

    // 3. Policy Engine Evaluation
    let decision = state.policy.evaluate(tool_name, &serialized_args, &[]);
    let mut edited = false;

    match decision.action {
        PolicyAction::Allow => {}
        PolicyAction::Redact => {
            redacted = true;
            let mut ev = RecordedEvent::new(session_id, EventType::SecretRedacted);
            ev.tool_name = Some(tool_name.to_string());
            ev.action = "redact".to_string();
            ev.status = "redacted".to_string();
            ev.payload = json!({
                "transport": transport,
                "rule": decision.matched_rule,
                "reason": decision.reason,
            });
            state.emit_event(ev).await;
            arguments = json!({"redacted": "[REDACTED_BY_LEASH:policy]"});
        }
        PolicyAction::Deny => {
            let mut ev = RecordedEvent::new(session_id, EventType::PolicyDeny);
            ev.tool_name = Some(tool_name.to_string());
            ev.action = "deny".to_string();
            ev.status = "blocked".to_string();
            ev.payload = json!({
                "transport": transport,
                "tool": tool_name,
                "rule": decision.matched_rule,
                "reason": decision.reason,
                "arguments": arguments,
            });
            state.emit_event(ev).await;
            return ToolInterceptVerdict::Blocked {
                code: -32001,
                message: format!("LEASH Policy Denied: {}", decision.reason),
                data: json!({
                    "code": "POLICY_DENY",
                    "rule": decision.matched_rule,
                }),
            };
        }
        PolicyAction::RequireApproval => {
            let intercept_id = uuid::Uuid::new_v4().to_string();
            let timeout_secs = state.config.server.hitl_timeout_secs;
            let rule_name = decision
                .matched_rule
                .clone()
                .unwrap_or_else(|| "policy-hitl".to_string());
            let info = PendingInterceptInfo {
                intercept_id: intercept_id.clone(),
                session_id: session_id.to_string(),
                transport: transport.to_string(),
                tool_name: tool_name.to_string(),
                arguments: arguments.clone(),
                rule_name: rule_name.clone(),
                reason: decision.reason.clone(),
                timeout_secs,
                created_at: Utc::now(),
            };

            let mut pend_ev = RecordedEvent::new(session_id, EventType::InterceptPending);
            pend_ev.tool_name = Some(tool_name.to_string());
            pend_ev.action = "require_approval".to_string();
            pend_ev.status = "pending".to_string();
            pend_ev.payload = serde_json::to_value(&info).unwrap_or(Value::Null);
            state.emit_event(pend_ev).await;

            match state
                .hitl
                .request_approval(info, &state.ws_tx, Duration::from_secs(timeout_secs))
                .await
            {
                HitlOutcome::Allowed => {
                    emit_intercept_resolved(state, session_id, tool_name, &intercept_id, "allow", false).await;
                }
                HitlOutcome::Edited(new_args) => {
                    edited = true;
                    arguments = new_args;
                    emit_intercept_resolved(state, session_id, tool_name, &intercept_id, "edit", false).await;
                }
                HitlOutcome::Denied { reason, timed_out } => {
                    emit_intercept_resolved(state, session_id, tool_name, &intercept_id, "deny", timed_out).await;
                    return ToolInterceptVerdict::Blocked {
                        code: -32002,
                        message: format!("LEASH HITL Intercept Denied: {}", reason),
                        data: json!({
                            "code": "INTERCEPT_DENIED",
                            "intercept_id": intercept_id,
                            "rule": rule_name,
                            "timed_out": timed_out,
                        }),
                    };
                }
            }
        }
    }

    // Record allowed MCP tool call event
    let mut call_ev = RecordedEvent::new(session_id, EventType::McpToolCall);
    call_ev.tool_name = Some(tool_name.to_string());
    call_ev.action = if edited { "edit" } else { "allow" }.to_string();
    call_ev.status = "forwarded".to_string();
    call_ev.payload = json!({
        "transport": transport,
        "tool": tool_name,
        "arguments": arguments,
        "redacted": redacted,
        "edited": edited,
    });
    state.emit_event(call_ev).await;

    ToolInterceptVerdict::Proceed {
        arguments,
        args_hash,
        redacted,
        edited,
    }
}

async fn emit_intercept_resolved(
    state: &AppState,
    session_id: &str,
    tool_name: &str,
    intercept_id: &str,
    decision: &str,
    timed_out: bool,
) {
    let mut ev = RecordedEvent::new(session_id, EventType::InterceptResolved);
    ev.tool_name = Some(tool_name.to_string());
    ev.action = decision.to_string();
    ev.status = if timed_out { "timeout" } else { decision }.to_string();
    ev.payload = json!({
        "intercept_id": intercept_id,
        "decision": decision,
        "timed_out": timed_out,
    });
    state.emit_event(ev).await;
}

/// Build a JSON-RPC 2.0 error response matching the original request `id`.
pub fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
            "data": data,
        }
    })
}
