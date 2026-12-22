use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const DEFAULT_PRICING_JSON: &str = include_str!("../../../pricing.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPricing {
    pub provider: String,
    /// USD per 1,000,000 input tokens
    pub input: f64,
    /// USD per 1,000,000 output tokens
    pub output: f64,
    /// USD per 1,000,000 cache-read tokens
    pub cache_read: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingTable {
    pub version: String,
    pub currency: String,
    pub unit: String,
    pub models: HashMap<String, ModelPricing>,
    pub fallback: ModelPricing,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct CostCalculator {
    table: PricingTable,
}

impl Default for CostCalculator {
    fn default() -> Self {
        Self::from_embedded()
    }
}

impl CostCalculator {
    pub fn from_embedded() -> Self {
        let table: PricingTable = serde_json::from_str(DEFAULT_PRICING_JSON)
            .expect("embedded pricing.json must be valid JSON");
        Self { table }
    }

    pub fn from_json(raw: &str) -> Result<Self> {
        let table: PricingTable = serde_json::from_str(raw)?;
        Ok(Self { table })
    }

    /// Resolve pricing for a model ID using exact match first, then longest prefix match
    /// (handling versioned suffixes like `claude-sonnet-4-5-20250929` or `gpt-4o-2024-08-06`).
    pub fn pricing_for_model(&self, model: &str) -> &ModelPricing {
        let normalized = model.trim().to_lowercase();
        let stripped = normalized
            .strip_prefix("models/")
            .unwrap_or(&normalized);

        if let Some(exact) = self.table.models.get(stripped) {
            return exact;
        }

        // Longest prefix match so `gpt-4o-mini-2025` matches `gpt-4o-mini` rather than `gpt-4o`.
        self.table
            .models
            .iter()
            .filter(|(k, _)| stripped.starts_with(k.as_str()))
            .max_by_key(|(k, _)| k.len())
            .map(|(_, v)| v)
            .unwrap_or(&self.table.fallback)
    }

    /// Calculate USD cost for the given model and token usage.
    pub fn calculate_cost(&self, model: &str, usage: TokenUsage) -> f64 {
        let p = self.pricing_for_model(model);
        let input_cost = (usage.input_tokens as f64 / 1_000_000.0) * p.input;
        let output_cost = (usage.output_tokens as f64 / 1_000_000.0) * p.output;
        let cache_cost = (usage.cache_read_tokens as f64 / 1_000_000.0) * p.cache_read;
        input_cost + output_cost + cache_cost
    }

    pub fn table(&self) -> &PricingTable {
        &self.table
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_exact_and_prefixed_model_costs() {
        let calc = CostCalculator::default();
        let usage = TokenUsage {
            input_tokens: 100_000,
            output_tokens: 10_000,
            cache_read_tokens: 50_000,
        };

        // claude-sonnet-4-5: input $3/M, output $15/M, cache $0.30/M
        // 0.30 + 0.15 + 0.015 = 0.465
        let cost = calc.calculate_cost("claude-sonnet-4-5-20250929", usage);
        assert!((cost - 0.465).abs() < 1e-9);

        // gpt-4o-mini should NOT match gpt-4o
        let mini_cost = calc.calculate_cost("gpt-4o-mini-2024-07-18", TokenUsage {
            input_tokens: 1_000_000,
            output_tokens: 0,
            cache_read_tokens: 0,
        });
        assert!((mini_cost - 0.15).abs() < 1e-9);

        // Gemini models/ prefix stripped
        let gemini_cost = calc.calculate_cost("models/gemini-2.5-pro", TokenUsage {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            cache_read_tokens: 0,
        });
        assert!((gemini_cost - 11.25).abs() < 1e-9);
    }

    #[test]
    fn falls_back_on_unknown_model() {
        let calc = CostCalculator::default();
        let cost = calc.calculate_cost("mystery-model-9000", TokenUsage {
            input_tokens: 1_000_000,
            output_tokens: 0,
            cache_read_tokens: 0,
        });
        assert!((cost - 3.00).abs() < 1e-9);
    }
}
