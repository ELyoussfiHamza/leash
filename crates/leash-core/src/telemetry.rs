use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventType {
    SessionStart,
    LlmRequest,
    LlmResponse,
    McpToolCall,
    McpToolResult,
    PolicyDeny,
    SecretRedacted,
    InjectionBlocked,
    LoopDetected,
    BudgetHalt,
    InterceptPending,
    InterceptResolved,
    KillAll,
}

impl EventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventType::SessionStart => "SESSION_START",
            EventType::LlmRequest => "LLM_REQUEST",
            EventType::LlmResponse => "LLM_RESPONSE",
            EventType::McpToolCall => "MCP_TOOL_CALL",
            EventType::McpToolResult => "MCP_TOOL_RESULT",
            EventType::PolicyDeny => "POLICY_DENY",
            EventType::SecretRedacted => "SECRET_REDACTED",
            EventType::InjectionBlocked => "INJECTION_BLOCKED",
            EventType::LoopDetected => "LOOP_DETECTED",
            EventType::BudgetHalt => "BUDGET_HALT",
            EventType::InterceptPending => "INTERCEPT_PENDING",
            EventType::InterceptResolved => "INTERCEPT_RESOLVED",
            EventType::KillAll => "KILL_ALL",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s {
            "SESSION_START" => EventType::SessionStart,
            "LLM_REQUEST" => EventType::LlmRequest,
            "LLM_RESPONSE" => EventType::LlmResponse,
            "MCP_TOOL_CALL" => EventType::McpToolCall,
            "MCP_TOOL_RESULT" => EventType::McpToolResult,
            "POLICY_DENY" => EventType::PolicyDeny,
            "SECRET_REDACTED" => EventType::SecretRedacted,
            "INJECTION_BLOCKED" => EventType::InjectionBlocked,
            "LOOP_DETECTED" => EventType::LoopDetected,
            "BUDGET_HALT" => EventType::BudgetHalt,
            "INTERCEPT_PENDING" => EventType::InterceptPending,
            "INTERCEPT_RESOLVED" => EventType::InterceptResolved,
            "KILL_ALL" => EventType::KillAll,
            _ => EventType::McpToolCall,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordedEvent {
    pub id: String,
    pub session_id: String,
    pub timestamp: DateTime<Utc>,
    pub event_type: EventType,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub tool_name: Option<String>,
    pub action: String,
    pub status: String,
    pub latency_ms: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cost_usd: f64,
    pub payload: Value,
}

impl RecordedEvent {
    pub fn new(session_id: impl Into<String>, event_type: EventType) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            session_id: session_id.into(),
            timestamp: Utc::now(),
            event_type,
            provider: None,
            model: None,
            tool_name: None,
            action: "allow".to_string(),
            status: "ok".to_string(),
            latency_ms: 0,
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            cost_usd: 0.0,
            payload: Value::Null,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub last_event_at: DateTime<Utc>,
    pub status: String,
    pub total_cost_usd: f64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub event_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingInterceptInfo {
    pub intercept_id: String,
    pub session_id: String,
    pub transport: String,
    pub tool_name: String,
    pub arguments: Value,
    pub rule_name: String,
    pub reason: String,
    pub timeout_secs: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterceptResolutionKind {
    Allow,
    Deny,
    Edit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterceptResolution {
    pub decision: InterceptResolutionKind,
    #[serde(default)]
    pub edited_args: Option<Value>,
}
