export type EventType =
  | 'SESSION_START'
  | 'LLM_REQUEST'
  | 'LLM_RESPONSE'
  | 'MCP_TOOL_CALL'
  | 'MCP_TOOL_RESULT'
  | 'POLICY_DENY'
  | 'SECRET_REDACTED'
  | 'INJECTION_BLOCKED'
  | 'LOOP_DETECTED'
  | 'BUDGET_HALT'
  | 'INTERCEPT_PENDING'
  | 'INTERCEPT_RESOLVED'
  | 'KILL_ALL';

export interface RecordedEvent {
  id: string;
  session_id: string;
  timestamp: string;
  event_type: EventType;
  provider?: string | null;
  model?: string | null;
  tool_name?: string | null;
  action: string;
  status: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cost_usd: number;
  payload: unknown;
}

export interface SessionSummary {
  id: string;
  started_at: string;
  last_event_at: string;
  status: string;
  total_cost_usd: number;
  total_input_tokens: number;
  total_output_tokens: number;
  total_cache_read_tokens: number;
  event_count: number;
}

export interface PendingInterceptInfo {
  intercept_id: string;
  session_id: string;
  transport: string;
  tool_name: string;
  arguments: unknown;
  rule_name: string;
  reason: string;
  timeout_secs: number;
  created_at: string;
}

export interface SystemStatus {
  total_cost_usd: number;
  budget_usd: number;
  burn_rate_per_min: number;
  active_sessions: number;
  killed: boolean;
  pending_intercepts: number;
  bind_addr: string;
  uptime_secs: number;
}

export interface DashboardSnapshot {
  status: SystemStatus;
  recent_events: RecordedEvent[];
  pending_intercepts: PendingInterceptInfo[];
}

export type WsMessage =
  | { type: 'SNAPSHOT'; data: DashboardSnapshot }
  | { type: 'EVENT'; data: RecordedEvent }
  | { type: 'INTERCEPT_PENDING'; data: PendingInterceptInfo }
  | {
      type: 'INTERCEPT_RESOLVED';
      data: { intercept_id: string; decision: string; timed_out: boolean };
    }
  | { type: 'STATUS_UPDATE'; data: SystemStatus };
