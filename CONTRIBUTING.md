# Contributing to LEASH

Thank you for helping make autonomous AI agent swarms safer!

## Development Setup

```bash
# 1. Build the embedded Mission Control UI (only needed when editing ui/)
cd ui && npm install && npm run build && cd ..

# 2. Run all Rust unit & integration tests
cargo test --workspace

# 3. Run the built-in Rogue Agent Simulator
cargo run -p leash-cli -- demo
```

## Pull Request Checklist

- All tests pass (`cargo test --workspace`) with zero compiler warnings.
- UI changes compile cleanly (`cd ui && npm run build`).
- New policy rules, secret patterns, or prompt-injection detectors include unit tests in `crates/leash-core`.
- Proxy/interception changes include integration tests in `crates/leash-proxy/tests/integration_tests.rs`.
