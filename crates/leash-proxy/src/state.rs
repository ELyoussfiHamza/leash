use crate::hitl::HitlManager;
use anyhow::Result;
use chrono::{DateTime, Utc};
use leash_core::{
    CostCalculator, EventStore, LeashConfig, LoopDetector, PendingInterceptInfo, PolicyEngine,
    RecordedEvent, SecurityFirewall,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::broadcast;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WsMessage {
    Snapshot(DashboardSnapshot),
    Event(RecordedEvent),
    InterceptPending(PendingInterceptInfo),
    InterceptResolved {
        intercept_id: String,
        decision: String,
        timed_out: bool,
    },
    StatusUpdate(SystemStatus),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    pub status: SystemStatus,
    pub recent_events: Vec<RecordedEvent>,
    pub pending_intercepts: Vec<PendingInterceptInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatus {
    pub total_cost_usd: f64,
    pub budget_usd: f64,
    pub burn_rate_per_min: f64,
    pub active_sessions: usize,
    pub killed: bool,
    pub pending_intercepts: usize,
    pub bind_addr: String,
    pub uptime_secs: u64,
}

pub struct AppState {
    pub config: LeashConfig,
    pub store: EventStore,
    pub pricing: CostCalculator,
    pub policy: PolicyEngine,
    pub firewall: SecurityFirewall,
    pub loop_detector: LoopDetector,
    pub hitl: HitlManager,
    pub http_client: reqwest::Client,
    pub ws_tx: broadcast::Sender<WsMessage>,
    pub killed: AtomicBool,
    pub started_at: DateTime<Utc>,
    active_sessions: RwLock<HashSet<String>>,
    session_spend: RwLock<HashMap<String, f64>>,
    spend_history: RwLock<Vec<(DateTime<Utc>, f64)>>,
}

impl AppState {
    pub fn new(config: LeashConfig, store: EventStore) -> Result<Arc<Self>> {
        let pricing = CostCalculator::from_embedded();
        let policy = PolicyEngine::compile(&config.policy)?;
        let firewall = SecurityFirewall::new(config.firewall.clone());
        let loop_detector = LoopDetector::new(config.loop_detector.clone());
        let hitl = HitlManager::new();
        let http_client = reqwest::Client::builder()
            .pool_max_idle_per_host(8)
            .build()?;
        let (ws_tx, _) = broadcast::channel(512);

        Ok(Arc::new(Self {
            config,
            store,
            pricing,
            policy,
            firewall,
            loop_detector,
            hitl,
            http_client,
            ws_tx,
            killed: AtomicBool::new(false),
            started_at: Utc::now(),
            active_sessions: RwLock::new(HashSet::new()),
            session_spend: RwLock::new(HashMap::new()),
            spend_history: RwLock::new(Vec::new()),
        }))
    }

    pub fn is_killed(&self) -> bool {
        self.killed.load(Ordering::SeqCst)
    }

    pub fn trigger_kill_all(&self) {
        self.killed.store(true, Ordering::SeqCst);
        self.hitl.deny_all(&self.ws_tx);
    }

    pub fn reset_kill_switch(&self) {
        self.killed.store(false, Ordering::SeqCst);
    }

    pub fn register_session(&self, session_id: &str) {
        let mut sessions = self.active_sessions.write().unwrap();
        sessions.insert(session_id.to_string());
    }

    pub fn get_session_spend(&self, session_id: &str) -> f64 {
        let map = self.session_spend.read().unwrap();
        *map.get(session_id).unwrap_or(&0.0)
    }

    pub fn get_total_live_spend(&self) -> f64 {
        let map = self.session_spend.read().unwrap();
        map.values().fold(0.0, |acc, v| acc + *v)
    }

    /// Add spend to a session and return the updated session total.
    pub fn add_session_spend(&self, session_id: &str, delta_usd: f64) -> f64 {
        if delta_usd <= 0.0 {
            return self.get_session_spend(session_id);
        }
        let new_total = {
            let mut map = self.session_spend.write().unwrap();
            let entry = map.entry(session_id.to_string()).or_insert(0.0);
            *entry += delta_usd;
            *entry
        };
        {
            let mut hist = self.spend_history.write().unwrap();
            let now = Utc::now();
            hist.push((now, delta_usd));
            let cutoff = now - chrono::Duration::seconds(60);
            hist.retain(|(ts, _)| *ts >= cutoff);
        }
        new_total
    }

    pub fn burn_rate_per_min(&self) -> f64 {
        let now = Utc::now();
        let cutoff = now - chrono::Duration::seconds(60);
        let hist = self.spend_history.read().unwrap();
        hist.iter()
            .filter(|(ts, _)| *ts >= cutoff)
            .fold(0.0, |acc, (_, usd)| acc + *usd)
    }

    pub fn status(&self) -> SystemStatus {
        let uptime_secs = (Utc::now() - self.started_at).num_seconds().max(0) as u64;
        SystemStatus {
            total_cost_usd: self.get_total_live_spend(),
            budget_usd: self.config.budget.max_cost_per_run,
            burn_rate_per_min: self.burn_rate_per_min(),
            active_sessions: self.active_sessions.read().unwrap().len(),
            killed: self.is_killed(),
            pending_intercepts: self.hitl.pending_count(),
            bind_addr: self.config.server.bind_addr.clone(),
            uptime_secs,
        }
    }

    /// Persist event to SQLite WAL store and broadcast over WebSocket telemetry channel.
    pub async fn emit_event(&self, event: RecordedEvent) {
        self.register_session(&event.session_id);
        if let Err(err) = self.store.record_event(event.clone()).await {
            tracing::error!("failed to persist event {}: {}", event.id, err);
        }
        let _ = self.ws_tx.send(WsMessage::Event(event));
        let _ = self.ws_tx.send(WsMessage::StatusUpdate(self.status()));
    }
}
