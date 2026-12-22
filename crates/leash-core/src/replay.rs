use crate::config::FirewallConfig;
use crate::firewall::SecurityFirewall;
use crate::telemetry::{RecordedEvent, SessionSummary};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
struct ReplayBundle {
    session: SessionSummary,
    events: Vec<RecordedEvent>,
    cost_by_model: Vec<ModelCostSummary>,
}

#[derive(Serialize)]
struct ModelCostSummary {
    model: String,
    calls: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cost_usd: f64,
}

/// Generate a single, self-contained, zero-dependency static HTML flight recorder replay.
/// All secrets are automatically redacted before serialization.
pub fn export_session_html(session: &SessionSummary, events: &[RecordedEvent]) -> String {
    let firewall = SecurityFirewall::new(FirewallConfig {
        redact_outbound_secrets: true,
        entropy_threshold: 4.3,
        block_prompt_injections: false,
    });

    let sanitized_events: Vec<RecordedEvent> = events
        .iter()
        .map(|ev| {
            let mut copy = ev.clone();
            let raw_payload = serde_json::to_string(&copy.payload).unwrap_or_default();
            let redacted = firewall.redact_outbound(&raw_payload);
            if redacted.had_secrets() {
                copy.payload = serde_json::from_str(&redacted.redacted_text)
                    .unwrap_or(serde_json::Value::String(redacted.redacted_text));
            }
            copy
        })
        .collect();

    let mut by_model: BTreeMap<String, ModelCostSummary> = BTreeMap::new();
    for ev in &sanitized_events {
        if ev.cost_usd > 0.0 || ev.model.is_some() {
            let key = ev
                .model
                .clone()
                .unwrap_or_else(|| ev.provider.clone().unwrap_or_else(|| "unknown".to_string()));
            let entry = by_model.entry(key.clone()).or_insert(ModelCostSummary {
                model: key,
                calls: 0,
                input_tokens: 0,
                output_tokens: 0,
                cache_read_tokens: 0,
                cost_usd: 0.0,
            });
            entry.calls += 1;
            entry.input_tokens += ev.input_tokens;
            entry.output_tokens += ev.output_tokens;
            entry.cache_read_tokens += ev.cache_read_tokens;
            entry.cost_usd += ev.cost_usd;
        }
    }

    let bundle = ReplayBundle {
        session: session.clone(),
        events: sanitized_events,
        cost_by_model: by_model.into_values().collect(),
    };

    // Escape `</` to prevent premature script tag termination.
    let json_data = serde_json::to_string(&bundle)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");

    let title_id = html_escape(&session.id);

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>LEASH Flight Recorder — {title_id}</title>
<style>
  :root {{
    --bg: #07090e;
    --panel: #0e131d;
    --panel-2: #141b29;
    --border: #1f2b3e;
    --text: #e6edf7;
    --muted: #8294b0;
    --cyan: #22d3ee;
    --emerald: #10b981;
    --amber: #f59e0b;
    --rose: #f43f5e;
    --violet: #a78bfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    line-height: 1.5;
  }}
  .header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 16px 24px;
    background: linear-gradient(90deg, #0b101a, #111827);
    border-bottom: 1px solid var(--border);
  }}
  .brand {{ display: flex; align-items: center; gap: 12px; }}
  .logo {{
    background: rgba(34, 211, 238, 0.14);
    border: 1px solid var(--cyan);
    color: var(--cyan);
    padding: 4px 10px;
    font-weight: 800;
    letter-spacing: 0.14em;
    border-radius: 4px;
  }}
  .badge {{
    background: rgba(16, 185, 129, 0.14);
    border: 1px solid var(--emerald);
    color: var(--emerald);
    padding: 4px 10px;
    font-size: 12px;
    font-weight: 700;
    border-radius: 999px;
  }}
  .container {{ max-width: 1320px; margin: 0 auto; padding: 20px 24px 48px; }}
  .stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }}
  .card-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; }}
  .card-val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  .grid {{ display: grid; grid-template-columns: 1.4fr 1fr; gap: 16px; }}
  @media (max-width: 960px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 12px;
    align-items: center;
  }}
  .btn {{
    background: var(--panel-2);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 6px 12px;
    border-radius: 6px;
    cursor: pointer;
    font-family: inherit;
    font-size: 12px;
  }}
  .btn.active {{ border-color: var(--cyan); color: var(--cyan); background: rgba(34, 211, 238, 0.1); }}
  input.search {{
    background: var(--panel-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 10px;
    font-family: inherit;
    font-size: 12px;
    min-width: 220px;
  }}
  .timeline {{
    display: flex;
    flex-direction: column;
    gap: 8px;
    max-height: 620px;
    overflow-y: auto;
  }}
  .ev {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-left: 3px solid var(--cyan);
    border-radius: 6px;
    padding: 10px 12px;
    cursor: pointer;
    transition: border-color 0.12s;
  }}
  .ev:hover, .ev.selected {{ border-color: var(--cyan); background: var(--panel-2); }}
  .ev.danger {{ border-left-color: var(--rose); }}
  .ev.warn {{ border-left-color: var(--amber); }}
  .ev.ok {{ border-left-color: var(--emerald); }}
  .ev-top {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; font-size: 12px; }}
  .pill {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 700;
    background: rgba(34, 211, 238, 0.12);
    color: var(--cyan);
  }}
  .pill.danger {{ background: rgba(244, 63, 94, 0.18); color: var(--rose); }}
  .pill.warn {{ background: rgba(245, 158, 11, 0.18); color: var(--amber); }}
  .pill.ok {{ background: rgba(16, 185, 129, 0.16); color: var(--emerald); }}
  .muted {{ color: var(--muted); font-size: 12px; }}
  pre {{
    margin: 0;
    background: #06080d;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 12px;
    overflow: auto;
    font-size: 12px;
    max-height: 460px;
    white-space: pre-wrap;
    word-break: break-word;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 8px 6px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  .section-title {{ font-size: 13px; text-transform: uppercase; letter-spacing: 0.1em; color: var(--muted); margin: 0 0 10px; }}
  .scrubber {{ width: 100%; margin: 8px 0 14px; accent-color: var(--cyan); }}
</style>
</head>
<body>
  <header class="header">
    <div class="brand">
      <span class="logo">LEASH</span>
      <div>
        <div style="font-weight:700;font-size:15px;">Time-Travel Flight Recorder</div>
        <div class="muted">Session: {title_id}</div>
      </div>
    </div>
    <span class="badge">Recorded with LEASH</span>
  </header>

  <main class="container">
    <section class="stats" id="stats"></section>

    <section class="card" style="margin-bottom:16px;">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
        <h2 class="section-title" style="margin:0;">Cost Breakdown & Cumulative Burn Curve</h2>
        <span class="muted" id="step-indicator"></span>
      </div>
      <input type="range" id="scrubber" class="scrubber" min="0" max="0" value="0" />
      <div id="cost-chart" style="width:100%;height:120px;margin-bottom:12px;"></div>
      <div id="model-table"></div>
    </section>

    <div class="grid">
      <section class="card">
        <h2 class="section-title">Interactive Event Timeline</h2>
        <div class="toolbar">
          <button class="btn active" data-filter="ALL">All</button>
          <button class="btn" data-filter="LLM">LLM</button>
          <button class="btn" data-filter="MCP">MCP</button>
          <button class="btn" data-filter="SECURITY">Security & Alerts</button>
          <input class="search" id="search" placeholder="Filter tool, model, payload..." />
        </div>
        <div class="timeline" id="timeline"></div>
      </section>

      <section class="card">
        <h2 class="section-title">Event Inspector (Secrets Auto-Redacted)</h2>
        <div id="inspector-meta" class="muted" style="margin-bottom:10px;">Select an event from the timeline.</div>
        <pre id="inspector-json">{{}}</pre>
      </section>
    </div>
  </main>

<script>
const BUNDLE = {json_data};
const events = BUNDLE.events || [];
const session = BUNDLE.session;
let activeFilter = "ALL";
let searchQuery = "";
let selectedIdx = events.length > 0 ? 0 : -1;

function severityClass(et) {{
  if (["BUDGET_HALT","LOOP_DETECTED","POLICY_DENY","INJECTION_BLOCKED","KILL_ALL"].includes(et)) return "danger";
  if (["SECRET_REDACTED","INTERCEPT_PENDING"].includes(et)) return "warn";
  return "ok";
}}

function matchesFilter(ev) {{
  if (activeFilter === "LLM" && !ev.event_type.startsWith("LLM_")) return false;
  if (activeFilter === "MCP" && !ev.event_type.startsWith("MCP_")) return false;
  if (activeFilter === "SECURITY" && !["POLICY_DENY","SECRET_REDACTED","INJECTION_BLOCKED","LOOP_DETECTED","BUDGET_HALT","INTERCEPT_PENDING","INTERCEPT_RESOLVED","KILL_ALL"].includes(ev.event_type)) return false;
  if (searchQuery) {{
    const blob = JSON.stringify(ev).toLowerCase();
    if (!blob.includes(searchQuery.toLowerCase())) return false;
  }}
  return true;
}}

function renderStats() {{
  const alerts = events.filter(e => severityClass(e.event_type) !== "ok").length;
  const stats = [
    ["Total Spend", "$" + Number(session.total_cost_usd || 0).toFixed(4), "var(--cyan)"],
    ["Total Tokens", ((session.total_input_tokens||0)+(session.total_output_tokens||0)).toLocaleString(), "var(--text)"],
    ["Recorded Events", String(events.length), "var(--emerald)"],
    ["Security Interventions", String(alerts), alerts > 0 ? "var(--rose)" : "var(--emerald)"],
    ["Session Status", String(session.status || "active").toUpperCase(), "var(--amber)"]
  ];
  document.getElementById("stats").innerHTML = stats.map(([k,v,c]) =>
    `<div class="card"><div class="card-label">${{k}}</div><div class="card-val" style="color:${{c}}">${{v}}</div></div>`
  ).join("");
}}

function renderCostChart(upToIdx) {{
  const slice = events.slice(0, upToIdx + 1);
  let cum = 0;
  const pts = slice.map((e, i) => {{ cum += (e.cost_usd || 0); return [i, cum]; }});
  const maxY = Math.max(cum, 0.0001);
  const w = 900, h = 110, pad = 12;
  const poly = pts.map(([i, y]) => {{
    const x = pts.length <= 1 ? pad : pad + (i / (pts.length - 1)) * (w - pad * 2);
    const py = h - pad - (y / maxY) * (h - pad * 2);
    return `${{x.toFixed(1)}},${{py.toFixed(1)}}`;
  }}).join(" ");
  document.getElementById("cost-chart").innerHTML = `
    <svg viewBox="0 0 ${{w}} ${{h}}" width="100%" height="110" preserveAspectRatio="none">
      <rect x="0" y="0" width="${{w}}" height="${{h}}" fill="#06080d" rx="6" />
      ${{pts.length ? `<polyline fill="none" stroke="#22d3ee" stroke-width="2.5" points="${{poly}}" />` : ""}}
      <text x="14" y="22" fill="#8294b0" font-size="11" font-family="monospace">Cumulative USD: $${{cum.toFixed(4)}} (Event ${{Math.min(upToIdx+1, events.length)}}/${{events.length}})</text>
    </svg>`;
  document.getElementById("step-indicator").textContent = `Time-Travel Cursor: #${{Math.min(upToIdx+1, events.length)}} of ${{events.length}}`;
}}

function renderModelTable() {{
  const rows = BUNDLE.cost_by_model || [];
  if (!rows.length) {{
    document.getElementById("model-table").innerHTML = `<div class="muted">No billable LLM turns in this session.</div>`;
    return;
  }}
  document.getElementById("model-table").innerHTML = `
    <table>
      <thead><tr><th>Model</th><th>Turns</th><th>Input Tok</th><th>Output Tok</th><th>Cache Read</th><th>Cost (USD)</th></tr></thead>
      <tbody>
        ${{rows.map(r => `<tr>
          <td>${{r.model}}</td><td>${{r.calls}}</td><td>${{r.input_tokens.toLocaleString()}}</td>
          <td>${{r.output_tokens.toLocaleString()}}</td><td>${{r.cache_read_tokens.toLocaleString()}}</td>
          <td style="color:var(--cyan);font-weight:700;">$${{Number(r.cost_usd).toFixed(4)}}</td>
        </tr>`).join("")}}
      </tbody>
    </table>`;
}}

function renderTimeline() {{
  const el = document.getElementById("timeline");
  el.innerHTML = "";
  events.forEach((ev, idx) => {{
    if (!matchesFilter(ev)) return;
    const sev = severityClass(ev.event_type);
    const div = document.createElement("div");
    div.className = `ev ${{sev}} ${{idx === selectedIdx ? "selected" : ""}}`;
    const subject = ev.tool_name || ev.model || ev.provider || "system";
    div.innerHTML = `
      <div class="ev-top">
        <div><span class="pill ${{sev}}">${{ev.event_type}}</span> <strong>${{subject}}</strong></div>
        <div class="muted">#${{idx + 1}} · ${{ev.latency_ms}}ms · $${{Number(ev.cost_usd||0).toFixed(4)}}</div>
      </div>
      <div class="muted" style="margin-top:4px;">${{new Date(ev.timestamp).toLocaleTimeString()}} · action=${{ev.action}} · status=${{ev.status}}</div>
    `;
    div.onclick = () => selectEvent(idx);
    el.appendChild(div);
  }});
}}

function selectEvent(idx) {{
  selectedIdx = idx;
  const scrubber = document.getElementById("scrubber");
  scrubber.value = String(idx);
  const ev = events[idx];
  if (ev) {{
    document.getElementById("inspector-meta").textContent =
      `Event #${{idx + 1}} · ${{ev.event_type}} · ${{ev.timestamp}} · Cost: $${{Number(ev.cost_usd||0).toFixed(4)}}`;
    document.getElementById("inspector-json").textContent = JSON.stringify(ev, null, 2);
  }}
  renderCostChart(idx);
  renderTimeline();
}}

document.querySelectorAll(".btn[data-filter]").forEach(btn => {{
  btn.onclick = () => {{
    document.querySelectorAll(".btn[data-filter]").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeFilter = btn.dataset.filter;
    renderTimeline();
  }};
}});
document.getElementById("search").oninput = (e) => {{ searchQuery = e.target.value; renderTimeline(); }};
const scrubber = document.getElementById("scrubber");
scrubber.max = String(Math.max(0, events.length - 1));
scrubber.value = String(Math.max(0, events.length - 1));
scrubber.oninput = (e) => selectEvent(Number(e.target.value));

renderStats();
renderModelTable();
if (events.length > 0) selectEvent(events.length - 1);
else renderCostChart(0);
</script>
</body>
</html>"##
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::EventType;
    use chrono::Utc;
    use serde_json::json;

    #[test]
    fn generates_standalone_html_and_redacts_secrets() {
        let session = SessionSummary {
            id: "sess-replay-1".to_string(),
            started_at: Utc::now(),
            last_event_at: Utc::now(),
            status: "completed".to_string(),
            total_cost_usd: 0.1234,
            total_input_tokens: 5000,
            total_output_tokens: 1000,
            total_cache_read_tokens: 0,
            event_count: 1,
        };
        let mut ev = RecordedEvent::new("sess-replay-1", EventType::McpToolCall);
        ev.tool_name = Some("http_post".to_string());
        ev.payload = json!({
            "secret": "sk-ant-api03-secretvalue1234567890abcdef",
            "xss": "</script><script>alert(1)</script>"
        });

        let html = export_session_html(&session, &[ev]);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("Recorded with LEASH"));
        assert!(!html.contains("sk-ant-api03-secretvalue1234567890abcdef"));
        assert!(html.contains("[REDACTED_BY_LEASH:anthropic_api_key]"));
        assert!(!html.contains("</script><script>alert(1)"));
    }
}
