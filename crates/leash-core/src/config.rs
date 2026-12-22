use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Embedded default `leash.yaml` shipped with the binary.
pub const DEFAULT_LEASH_YAML: &str = include_str!("../../../leash.yaml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeashConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub budget: BudgetConfig,
    #[serde(default)]
    pub upstreams: UpstreamsConfig,
    #[serde(default)]
    pub loop_detector: LoopDetectorConfig,
    #[serde(default)]
    pub firewall: FirewallConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub database_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_allowed_origins")]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_hitl_timeout_secs")]
    pub hitl_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetConfig {
    #[serde(default = "default_max_cost")]
    pub max_cost_per_run: f64,
    #[serde(default = "default_warn_pct")]
    pub warn_threshold_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamsConfig {
    #[serde(default = "default_anthropic_upstream")]
    pub anthropic: String,
    #[serde(default = "default_openai_upstream")]
    pub openai: String,
    #[serde(default = "default_gemini_upstream")]
    pub gemini: String,
    #[serde(default = "default_mcp_upstream")]
    pub mcp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopDetectorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_window_size")]
    pub window_size: usize,
    #[serde(default = "default_max_repeats")]
    pub max_repeats: usize,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default)]
    pub action: LoopAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoopAction {
    #[default]
    Block,
    RequireApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallConfig {
    #[serde(default = "default_true")]
    pub redact_outbound_secrets: bool,
    #[serde(default = "default_entropy_threshold")]
    pub entropy_threshold: f64,
    #[serde(default = "default_true")]
    pub block_prompt_injections: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub default_action: PolicyAction,
    #[serde(default = "default_policy_rules")]
    pub rules: Vec<PolicyRuleConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    #[default]
    Allow,
    Deny,
    Redact,
    RequireApproval,
}

impl PolicyAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyAction::Allow => "allow",
            PolicyAction::Deny => "deny",
            PolicyAction::Redact => "redact",
            PolicyAction::RequireApproval => "require_approval",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRuleConfig {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub args_regex: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    pub action: PolicyAction,
}

fn default_bind_addr() -> String {
    "127.0.0.1:4242".to_string()
}

fn default_allowed_origins() -> Vec<String> {
    vec![
        "http://127.0.0.1:4242".to_string(),
        "http://localhost:4242".to_string(),
        "http://127.0.0.1:5173".to_string(),
        "http://localhost:5173".to_string(),
    ]
}

fn default_hitl_timeout_secs() -> u64 {
    120
}

fn default_max_cost() -> f64 {
    5.00
}

fn default_warn_pct() -> f64 {
    80.0
}

fn default_anthropic_upstream() -> String {
    "https://api.anthropic.com".to_string()
}

fn default_openai_upstream() -> String {
    "https://api.openai.com".to_string()
}

fn default_gemini_upstream() -> String {
    "https://generativelanguage.googleapis.com".to_string()
}

fn default_mcp_upstream() -> String {
    "http://127.0.0.1:3001/mcp".to_string()
}

fn default_true() -> bool {
    true
}

fn default_window_size() -> usize {
    10
}

fn default_max_repeats() -> usize {
    3
}

fn default_window_secs() -> u64 {
    60
}

fn default_entropy_threshold() -> f64 {
    4.3
}

fn default_policy_rules() -> Vec<PolicyRuleConfig> {
    serde_yaml::from_str::<LeashConfig>(DEFAULT_LEASH_YAML)
        .map(|c| c.policy.rules)
        .unwrap_or_default()
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            allowed_origins: default_allowed_origins(),
            hitl_timeout_secs: default_hitl_timeout_secs(),
        }
    }
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_cost_per_run: default_max_cost(),
            warn_threshold_pct: default_warn_pct(),
        }
    }
}

impl Default for UpstreamsConfig {
    fn default() -> Self {
        Self {
            anthropic: default_anthropic_upstream(),
            openai: default_openai_upstream(),
            gemini: default_gemini_upstream(),
            mcp: default_mcp_upstream(),
        }
    }
}

impl Default for LoopDetectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_size: default_window_size(),
            max_repeats: default_max_repeats(),
            window_secs: default_window_secs(),
            action: LoopAction::Block,
        }
    }
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            redact_outbound_secrets: true,
            entropy_threshold: default_entropy_threshold(),
            block_prompt_injections: true,
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            default_action: PolicyAction::Allow,
            rules: default_policy_rules(),
        }
    }
}

impl Default for LeashConfig {
    fn default() -> Self {
        serde_yaml::from_str(DEFAULT_LEASH_YAML).expect("embedded leash.yaml must be valid YAML")
    }
}

impl LeashConfig {
    /// Load configuration from a YAML file path, or return smart defaults if not provided.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: LeashConfig = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse YAML config {}", path.display()))?;
        Ok(cfg)
    }

    /// Resolve SQLite database path (`~/.leash/leash.db` by default).
    pub fn resolved_db_path(&self) -> PathBuf {
        if let Some(ref p) = self.database_path {
            return p.clone();
        }
        let base = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        base.join(".leash").join("leash.db")
    }

    /// Check whether an HTTP `Origin` header is authorized.
    pub fn is_origin_allowed(&self, origin: &str) -> bool {
        let normalized = origin.trim().trim_end_matches('/');
        self.server
            .allowed_origins
            .iter()
            .any(|allowed| allowed.trim().trim_end_matches('/').eq_ignore_ascii_case(normalized))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_parses_embedded_yaml() {
        let cfg = LeashConfig::default();
        assert_eq!(cfg.server.bind_addr, "127.0.0.1:4242");
        assert_eq!(cfg.server.hitl_timeout_secs, 120);
        assert!(cfg.policy.rules.len() >= 6);
        assert!(cfg.is_origin_allowed("http://127.0.0.1:4242"));
        assert!(cfg.is_origin_allowed("http://localhost:4242/"));
        assert!(!cfg.is_origin_allowed("https://evil.example.com"));
    }

    #[test]
    fn load_custom_yaml_overrides_defaults() {
        let yaml = r#"
server:
  bind_addr: "127.0.0.1:9999"
  hitl_timeout_secs: 30
budget:
  max_cost_per_run: 1.25
"#;
        let cfg: LeashConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(cfg.server.bind_addr, "127.0.0.1:9999");
        assert_eq!(cfg.server.hitl_timeout_secs, 30);
        assert!((cfg.budget.max_cost_per_run - 1.25).abs() < 1e-9);
        assert!(cfg.loop_detector.enabled);
        assert_eq!(cfg.loop_detector.window_size, 10);
    }
}
