use crate::state::WsMessage;
use anyhow::{anyhow, Result};
use leash_core::{InterceptResolution, InterceptResolutionKind, PendingInterceptInfo};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{broadcast, oneshot};

struct PendingEntry {
    info: PendingInterceptInfo,
    tx: oneshot::Sender<InterceptResolution>,
}

#[derive(Debug, Clone)]
pub enum HitlOutcome {
    Allowed,
    Edited(serde_json::Value),
    Denied { reason: String, timed_out: bool },
}

pub struct HitlManager {
    pending: Mutex<HashMap<String, PendingEntry>>,
}

impl Default for HitlManager {
    fn default() -> Self {
        Self::new()
    }
}

impl HitlManager {
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    pub fn list_pending(&self) -> Vec<PendingInterceptInfo> {
        let guard = self.pending.lock().unwrap();
        let mut items: Vec<PendingInterceptInfo> =
            guard.values().map(|e| e.info.clone()).collect();
        items.sort_by_key(|i| i.created_at);
        items
    }

    /// Park a request on a `tokio::sync::oneshot` channel until a human resolves it via
    /// `POST /api/intercepts/:id/resolve` or the timeout elapses (fail-closed Deny).
    pub async fn request_approval(
        &self,
        info: PendingInterceptInfo,
        ws_tx: &broadcast::Sender<WsMessage>,
        timeout: Duration,
    ) -> HitlOutcome {
        let intercept_id = info.intercept_id.clone();
        let (tx, rx) = oneshot::channel();

        {
            let mut guard = self.pending.lock().unwrap();
            guard.insert(
                intercept_id.clone(),
                PendingEntry {
                    info: info.clone(),
                    tx,
                },
            );
        }

        let _ = ws_tx.send(WsMessage::InterceptPending(info));

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(resolution)) => match resolution.decision {
                InterceptResolutionKind::Allow => {
                    let _ = ws_tx.send(WsMessage::InterceptResolved {
                        intercept_id,
                        decision: "allow".to_string(),
                        timed_out: false,
                    });
                    HitlOutcome::Allowed
                }
                InterceptResolutionKind::Edit => {
                    let _ = ws_tx.send(WsMessage::InterceptResolved {
                        intercept_id,
                        decision: "edit".to_string(),
                        timed_out: false,
                    });
                    if let Some(edited) = resolution.edited_args {
                        HitlOutcome::Edited(edited)
                    } else {
                        HitlOutcome::Allowed
                    }
                }
                InterceptResolutionKind::Deny => {
                    let _ = ws_tx.send(WsMessage::InterceptResolved {
                        intercept_id,
                        decision: "deny".to_string(),
                        timed_out: false,
                    });
                    HitlOutcome::Denied {
                        reason: "Denied by human operator".to_string(),
                        timed_out: false,
                    }
                }
            },
            Ok(Err(_closed)) => {
                self.pending.lock().unwrap().remove(&intercept_id);
                let _ = ws_tx.send(WsMessage::InterceptResolved {
                    intercept_id,
                    decision: "deny".to_string(),
                    timed_out: false,
                });
                HitlOutcome::Denied {
                    reason: "Intercept channel closed (fail-closed)".to_string(),
                    timed_out: false,
                }
            }
            Err(_elapsed) => {
                // Fail-closed on timeout!
                self.pending.lock().unwrap().remove(&intercept_id);
                let _ = ws_tx.send(WsMessage::InterceptResolved {
                    intercept_id,
                    decision: "deny".to_string(),
                    timed_out: true,
                });
                HitlOutcome::Denied {
                    reason: format!(
                        "HITL approval timed out after {}s (fail-closed)",
                        timeout.as_secs()
                    ),
                    timed_out: true,
                }
            }
        }
    }

    pub fn resolve(
        &self,
        intercept_id: &str,
        resolution: InterceptResolution,
    ) -> Result<PendingInterceptInfo> {
        let entry = {
            let mut guard = self.pending.lock().unwrap();
            guard.remove(intercept_id)
        };
        match entry {
            Some(entry) => {
                let info = entry.info;
                let _ = entry.tx.send(resolution);
                Ok(info)
            }
            None => Err(anyhow!("intercept '{}' not found or already resolved", intercept_id)),
        }
    }

    /// Immediately deny all parked HITL intercepts (called when KILL ALL is triggered).
    pub fn deny_all(&self, ws_tx: &broadcast::Sender<WsMessage>) {
        let entries: Vec<(String, PendingEntry)> = {
            let mut guard = self.pending.lock().unwrap();
            guard.drain().collect()
        };
        for (id, entry) in entries {
            let _ = entry.tx.send(InterceptResolution {
                decision: InterceptResolutionKind::Deny,
                edited_args: None,
            });
            let _ = ws_tx.send(WsMessage::InterceptResolved {
                intercept_id: id,
                decision: "deny".to_string(),
                timed_out: false,
            });
        }
    }
}
