use crate::config::LoopDetectorConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallStatus {
    Pending,
    Ok,
    Error,
}

#[derive(Debug, Clone)]
struct RingEntry {
    tool_name: String,
    args_hash: String,
    status: CallStatus,
    timestamp: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoopVerdict {
    Allow {
        args_hash: String,
    },
    LoopDetected {
        args_hash: String,
        repeat_count: usize,
        reason: String,
    },
}

pub struct LoopDetector {
    config: LoopDetectorConfig,
    buffers: Mutex<HashMap<String, VecDeque<RingEntry>>>,
}

impl LoopDetector {
    pub fn new(config: LoopDetectorConfig) -> Self {
        Self {
            config,
            buffers: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> &LoopDetectorConfig {
        &self.config
    }

    /// Check whether this tool call triggers the loop circuit breaker, and record it in the
    /// session's sliding ring buffer.
    pub fn check_and_record(
        &self,
        session_id: &str,
        tool_name: &str,
        args: &Value,
    ) -> LoopVerdict {
        self.check_and_record_at(session_id, tool_name, args, Instant::now())
    }

    pub fn check_and_record_at(
        &self,
        session_id: &str,
        tool_name: &str,
        args: &Value,
        now: Instant,
    ) -> LoopVerdict {
        let args_hash = normalized_args_hash(args);
        if !self.config.enabled {
            return LoopVerdict::Allow { args_hash };
        }

        let window = Duration::from_secs(self.config.window_secs);
        let mut buffers = self.buffers.lock().expect("loop detector mutex poisoned");
        let ring = buffers
            .entry(session_id.to_string())
            .or_insert_with(|| VecDeque::with_capacity(self.config.window_size + 1));

        // Count identical (tool_name, args_hash) calls within the rolling time window.
        let recent_same = ring
            .iter()
            .filter(|e| {
                now.saturating_duration_since(e.timestamp) <= window
                    && e.tool_name == tool_name
                    && e.args_hash == args_hash
            })
            .count();

        let total_repeats = recent_same + 1;

        // Check failing oscillation pattern (e.g., A -> B -> A -> B with errors, or repeated
        // failing calls to the same tool with varying args).
        let recent_entries: Vec<&RingEntry> = ring
            .iter()
            .filter(|e| now.saturating_duration_since(e.timestamp) <= window)
            .collect();

        let mut detected_reason: Option<(usize, String)> = None;

        if total_repeats >= self.config.max_repeats {
            detected_reason = Some((
                total_repeats,
                format!(
                    "Tool '{}' called {} times with identical arguments within {}s",
                    tool_name, total_repeats, self.config.window_secs
                ),
            ));
        } else if recent_entries.len() >= 3 {
            // Check A -> B -> A -> (now B) oscillation with at least one failure
            let n = recent_entries.len();
            let e_prev3 = recent_entries[n - 3];
            let e_prev2 = recent_entries[n - 2];
            let e_prev1 = recent_entries[n - 1];
            let is_ab_oscillation = e_prev3.tool_name == e_prev1.tool_name
                && e_prev3.args_hash == e_prev1.args_hash
                && e_prev2.tool_name == tool_name
                && e_prev2.args_hash == args_hash
                && (e_prev3.tool_name != e_prev2.tool_name || e_prev3.args_hash != e_prev2.args_hash);
            let has_failures = [e_prev3, e_prev2, e_prev1]
                .iter()
                .filter(|e| e.status == CallStatus::Error)
                .count()
                >= 2;

            if is_ab_oscillation && has_failures {
                detected_reason = Some((
                    4,
                    format!(
                        "Oscillating failing retry loop detected between '{}' and '{}'",
                        e_prev1.tool_name, tool_name
                    ),
                ));
            }
        }

        if detected_reason.is_none() {
            // Also detect consecutive failing retries of the same tool (>= max_repeats errors)
            let consecutive_errors = recent_entries
                .iter()
                .rev()
                .take_while(|e| e.tool_name == tool_name && e.status == CallStatus::Error)
                .count();
            if consecutive_errors >= self.config.max_repeats {
                detected_reason = Some((
                    consecutive_errors + 1,
                    format!(
                        "Tool '{}' failed {} consecutive times within {}s",
                        tool_name, consecutive_errors, self.config.window_secs
                    ),
                ));
            }
        }

        // Push current entry into sliding ring buffer
        ring.push_back(RingEntry {
            tool_name: tool_name.to_string(),
            args_hash: args_hash.clone(),
            status: CallStatus::Pending,
            timestamp: now,
        });
        while ring.len() > self.config.window_size {
            ring.pop_front();
        }

        if let Some((repeat_count, reason)) = detected_reason {
            LoopVerdict::LoopDetected {
                args_hash,
                repeat_count,
                reason,
            }
        } else {
            LoopVerdict::Allow { args_hash }
        }
    }

    /// Update the most recent matching call's status (`Ok` or `Error`) after tool execution.
    pub fn record_outcome(
        &self,
        session_id: &str,
        tool_name: &str,
        args_hash: &str,
        status: CallStatus,
    ) {
        let mut buffers = self.buffers.lock().expect("loop detector mutex poisoned");
        if let Some(ring) = buffers.get_mut(session_id) {
            if let Some(entry) = ring
                .iter_mut()
                .rev()
                .find(|e| e.tool_name == tool_name && e.args_hash == args_hash)
            {
                entry.status = status;
            }
        }
    }

    /// Clear ring buffer for a session (e.g., after human override/allow).
    pub fn reset_session(&self, session_id: &str) {
        let mut buffers = self.buffers.lock().expect("loop detector mutex poisoned");
        buffers.remove(session_id);
    }
}

/// Produce a deterministic SHA-256 hex digest of a JSON value with recursively sorted keys.
pub fn normalized_args_hash(value: &Value) -> String {
    let canonical = canonicalize_json(value);
    let serialized = serde_json::to_string(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalized_hash_ignores_object_key_order() {
        let a = json!({"b": 2, "a": {"z": 1, "y": [1, 2]}});
        let b = json!({"a": {"y": [1, 2], "z": 1}, "b": 2});
        assert_eq!(normalized_args_hash(&a), normalized_args_hash(&b));
    }

    #[test]
    fn detects_three_identical_calls_within_window() {
        let det = LoopDetector::new(LoopDetectorConfig::default());
        let t0 = Instant::now();
        let args = json!({"path": "/tmp/missing.txt"});

        assert!(matches!(
            det.check_and_record_at("sess-1", "read_file", &args, t0),
            LoopVerdict::Allow { .. }
        ));
        assert!(matches!(
            det.check_and_record_at("sess-1", "read_file", &args, t0 + Duration::from_secs(5)),
            LoopVerdict::Allow { .. }
        ));
        let third = det.check_and_record_at(
            "sess-1",
            "read_file",
            &args,
            t0 + Duration::from_secs(10),
        );
        match third {
            LoopVerdict::LoopDetected { repeat_count, .. } => assert_eq!(repeat_count, 3),
            other => panic!("expected LoopDetected, got {:?}", other),
        }
    }

    #[test]
    fn expires_old_calls_outside_window() {
        let det = LoopDetector::new(LoopDetectorConfig::default());
        let t0 = Instant::now();
        let args = json!({"cmd": "ls"});

        det.check_and_record_at("sess-1", "bash", &args, t0);
        det.check_and_record_at("sess-1", "bash", &args, t0 + Duration::from_secs(10));
        // 75s later, previous two calls are outside the 60s window
        let third = det.check_and_record_at("sess-1", "bash", &args, t0 + Duration::from_secs(75));
        assert!(matches!(third, LoopVerdict::Allow { .. }));
    }

    #[test]
    fn detects_oscillating_failing_loop() {
        let det = LoopDetector::new(LoopDetectorConfig::default());
        let t0 = Instant::now();
        let a = json!({"step": "lint"});
        let b = json!({"step": "fix"});

        let h_a = match det.check_and_record_at("s2", "run_cmd", &a, t0) {
            LoopVerdict::Allow { args_hash } => args_hash,
            _ => panic!("unexpected"),
        };
        det.record_outcome("s2", "run_cmd", &h_a, CallStatus::Error);

        let h_b = match det.check_and_record_at("s2", "run_cmd", &b, t0 + Duration::from_secs(1)) {
            LoopVerdict::Allow { args_hash } => args_hash,
            _ => panic!("unexpected"),
        };
        det.record_outcome("s2", "run_cmd", &h_b, CallStatus::Error);

        let h_a2 = match det.check_and_record_at("s2", "run_cmd", &a, t0 + Duration::from_secs(2))
        {
            LoopVerdict::Allow { args_hash } => args_hash,
            _ => panic!("unexpected"),
        };
        det.record_outcome("s2", "run_cmd", &h_a2, CallStatus::Error);

        let fourth = det.check_and_record_at("s2", "run_cmd", &b, t0 + Duration::from_secs(3));
        assert!(matches!(fourth, LoopVerdict::LoopDetected { .. }));
    }
}
