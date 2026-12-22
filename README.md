<p align="center">
  <img src="media/logo.svg" alt="LEASH logo" width="84" />
</p>

<h1 align="center">LEASH</h1>

<p align="center">
  Local-first proxy, circuit breaker, and flight recorder for autonomous AI agents.<br/>
  Single Rust binary. Embedded UI. Runs strictly on <code>127.0.0.1:4242</code>.
</p>

<p align="center">
  <a href="https://github.com/ELyoussfiHamza/leash/actions/workflows/ci.yml"><img src="https://github.com/ELyoussfiHamza/leash/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22d3ee.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/rust-single%20binary-orange.svg" alt="Rust Single Binary" />
  <img src="https://img.shields.io/badge/MCP-2026--07--28%20%2B%20legacy-10b981.svg" alt="MCP Dual Era" />
</p>

<p align="center">
  <img src="media/leash-demo.gif" alt="LEASH live rogue-agent interception demo" width="880" />
</p>

---

### Why this exists

Autonomous coding agents (Claude Code, Codex, OpenClaw, Cursor, custom MCP loops) are fast until one gets stuck retrying a failing tool 40 times, dumps a `.env` secret into an upstream prompt, or decides `rm -rf` is the quickest fix.

LEASH sits locally on `127.0.0.1:4242` in front of your LLM APIs and MCP servers. No cloud relay, no account, no SaaS dependency.

### What it intercepts

- **Streaming LLM Budget Breaker (`/v1/anthropic/*`, `/v1/openai/*`, `/v1/gemini/*`)**  
  Streams SSE through with minimal overhead while parsing `input_tokens`, `output_tokens`, `cache_read_tokens`, and model IDs in-flight against embedded [`pricing.json`](pricing.json). Auto-injects `stream_options.include_usage` for OpenAI streams. Cross your USD cap and LEASH drops the upstream stream, logs `BUDGET_HALT`, and returns `HTTP 402 Payment Required`.
- **Pause-and-Await HITL (`leash.yaml`)**  
  Dangerous calls (`rm -rf`, `git push --force`, `DROP TABLE`, `.env`) park on a `tokio::sync::oneshot` channel and pop a live approval modal in Mission Control. You can `[ALLOW]`, rewrite the JSON arguments with `[EDIT & ALLOW]`, or `[DENY]`. Fails closed (`Deny`) on timeout.
- **Loop Killer**  
  Tracks a per-session sliding ring buffer of canonicalized `(tool_name, args_hash, status)`. Freezes execution on `>= 3` identical calls in `60s` or oscillating failing retry loops (`LOOP_DETECTED`).
- **Outbound DLP & Inbound Prompt-Injection Filter**  
  Redacts Anthropic (`sk-ant-...`), OpenAI (`sk-...`), AWS (`AKIA...`), GitHub PATs (`ghp_...`), PEM private keys, and high-entropy credentials before bytes leave localhost (`SECRET_REDACTED`). Scans MCP tool responses for instruction overrides and hidden `<system>` tags (`INJECTION_BLOCKED`).
- **Dual-Era MCP Interception**  
  - `stdio` wrapper (`leash wrap -- <cmd> <args...>`): intercepts JSON-RPC 2.0 on `stdin`/`stdout`, leaves `stderr` untouched.
  - Streamable HTTP (`/mcp`): handles **MCP `2026-07-28`** (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, stateless JSON/SSE) and **Legacy `2025-03-26` / `2025-11-25`** (`Mcp-Session-Id`, `Last-Event-Id`), with strict `Origin` + `Host` checks (`403 Forbidden` on DNS rebinding).
- **SQLite WAL Flight Recorder & Offline HTML Replay**  
  Logs every turn, tool call, latency, and USD cost to `~/.leash/leash.db`. One command (or one click in the UI) exports a single, zero-dependency, secret-redacted HTML replay file.

---

### Screenshots

<table>
  <tr>
    <td width="50%">
      <img src="media/leash-hitl-modal.png" alt="HITL Pause and Edit Modal" />
      <p align="center"><sub>Live HITL modal intercepting <code>rm -rf ./prod-db</code> with JSON editor & fail-closed countdown</sub></p>
    </td>
    <td width="50%">
      <img src="media/leash-mission-control.png" alt="Mission Control Dashboard" />
      <p align="center"><sub>Live burn ticker, swarm topology graph, event stream & global KILL ALL switch</sub></p>
    </td>
  </tr>
</table>

---

### Quickstart (1-Command Rogue Agent Demo)

```bash
git clone https://github.com/ELyoussfiHamza/leash.git
cd leash
cargo build --release
./target/release/leash demo
```

> `ui/dist` is committed so `cargo build --release` works with **Rust only** (no Node.js required unless you modify the frontend).

Open **`http://127.0.0.1:4242`** to watch the built-in simulator stream tokens, leak a fake `sk-ant-...` key, trigger a prompt injection and a 3x tool loop, pause on `rm -rf ./prod-db` for your live approval/edit, and trip the `HTTP 402` budget breaker.

Export the recorded session to a standalone HTML file:

```bash
./target/release/leash replay latest --export replay.html
```

---

### Wire Your Agents

```bash
./target/release/leash init              # writes default leash.yaml
./target/release/leash start --budget 5.00
```

**Claude Code / Anthropic SDK**
```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:4242/v1/anthropic"
claude
```

**OpenAI / Codex**
```bash
export OPENAI_BASE_URL="http://127.0.0.1:4242/v1/openai/v1"
```

**Gemini**
```bash
export GEMINI_API_BASE_URL="http://127.0.0.1:4242/v1/gemini"
```

**Cursor / Claude Desktop (stdio MCP wrapper)**
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/path/to/leash",
      "args": ["wrap", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
    }
  }
}
```

**Streamable HTTP MCP**
```bash
./target/release/leash start --mcp-upstream http://127.0.0.1:3001/mcp
# Point your MCP client at http://127.0.0.1:4242/mcp
```

---

### Policy Config (`leash.yaml`)

```yaml
server:
  bind_addr: "127.0.0.1:4242"
  allowed_origins:
    - "http://127.0.0.1:4242"
    - "http://localhost:4242"
  hitl_timeout_secs: 120

budget:
  max_cost_per_run: 5.00

loop_detector:
  enabled: true
  window_size: 10
  max_repeats: 3
  window_secs: 60
  action: "block"               # "block" | "require_approval"

firewall:
  redact_outbound_secrets: true
  entropy_threshold: 4.3
  block_prompt_injections: true

policy:
  default_action: "allow"
  rules:
    - name: "gate-rm-rf"
      args_regex: '(?i)\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-rf|-fr)\b'
      action: "require_approval"
    - name: "block-curl-pipe-sh"
      args_regex: '(?i)(curl|wget)\s+[^\n|]*\|\s*(ba|z|da)?sh\b'
      action: "deny"
    - name: "block-metadata-ssrf"
      domain: "169.254.169.254"
      action: "deny"
```

---

### REST & WebSocket API

| Endpoint | Purpose |
|---|---|
| `GET /` | Embedded React Mission Control UI |
| `GET /ws/telemetry` | Live WebSocket stream (Origin-validated) |
| `GET /api/status` | Live spend, burn rate, active sessions, kill switch state |
| `GET /api/sessions` | Recorded SQLite sessions |
| `GET /api/sessions/:id/events` | Event timeline for a session |
| `GET /api/sessions/:id/replay` | Download standalone HTML replay |
| `GET /api/intercepts` | List parked HITL intercepts |
| `POST /api/intercepts/:id/resolve` | Resolve parked call (`allow` / `deny` / `edit`) |
| `POST /api/kill-all` | Emergency kill switch (drops all active traffic & parked calls) |
| `POST /api/reset-kill` | Re-arm proxy |

---

### Architecture

```text
  Claude Code / Cursor / Codex / MCP Agents
                      │
                      ▼
       ┌──────────────────────────────┐
       │     LEASH (127.0.0.1:4242)   │◄──► Mission Control UI (/ & /ws/telemetry)
       │  • Origin/Host 403 Guard     │
       │  • Outbound Secret Redactor  │
       │  • Loop Killer Ring Buffer   │
       │  • Policy + HITL oneshot     │
       │  • SSE Cost Parser + 402 Cap │
       │  • Inbound Injection Filter  │
       └──────────────┬───────────────┘
                      │
        ┌─────────────┴─────────────┐
        ▼                           ▼
  Anthropic / OpenAI / Gemini    MCP Servers (HTTP & stdio)
        └─────────────┬─────────────┘
                      ▼
        ~/.leash/leash.db (SQLite WAL) ──► replay.html
```

### License

MIT — see [LICENSE](LICENSE).
