import { useMemo } from 'react';
import type { RecordedEvent } from '../types';

interface NodeGraphProps {
  events: RecordedEvent[];
  killed: boolean;
  pendingCount: number;
}

interface TargetNode {
  id: string;
  label: string;
  kind: 'llm' | 'mcp';
  calls: number;
  blocked: number;
  cost: number;
}

export function NodeGraph({ events, killed, pendingCount }: NodeGraphProps) {
  const { agents, targets, totalBlocked, totalRedacted } = useMemo(() => {
    const agentMap = new Map<string, { id: string; count: number; alert: boolean }>();
    const targetMap = new Map<string, TargetNode>();
    let blockedCount = 0;
    let redactedCount = 0;

    for (const ev of events) {
      const isAlert = [
        'POLICY_DENY',
        'LOOP_DETECTED',
        'BUDGET_HALT',
        'INJECTION_BLOCKED',
        'KILL_ALL',
      ].includes(ev.event_type);
      if (isAlert) blockedCount += 1;
      if (ev.event_type === 'SECRET_REDACTED') redactedCount += 1;

      if (ev.session_id && ev.session_id !== 'system') {
        const cur = agentMap.get(ev.session_id) ?? {
          id: ev.session_id,
          count: 0,
          alert: false,
        };
        cur.count += 1;
        cur.alert = cur.alert || isAlert;
        agentMap.set(ev.session_id, cur);
      }

      if (ev.provider) {
        const key = `llm:${ev.provider}`;
        const cur = targetMap.get(key) ?? {
          id: key,
          label: ev.model || ev.provider.toUpperCase(),
          kind: 'llm' as const,
          calls: 0,
          blocked: 0,
          cost: 0,
        };
        cur.calls += 1;
        cur.cost += ev.cost_usd || 0;
        if (isAlert) cur.blocked += 1;
        targetMap.set(key, cur);
      } else if (ev.tool_name) {
        const key = `mcp:${ev.tool_name}`;
        const cur = targetMap.get(key) ?? {
          id: key,
          label: ev.tool_name,
          kind: 'mcp' as const,
          calls: 0,
          blocked: 0,
          cost: 0,
        };
        cur.calls += 1;
        if (isAlert) cur.blocked += 1;
        targetMap.set(key, cur);
      }
    }

    return {
      agents: Array.from(agentMap.values()).slice(0, 5),
      targets: Array.from(targetMap.values()).slice(0, 6),
      totalBlocked: blockedCount,
      totalRedacted: redactedCount,
    };
  }, [events]);

  const width = 680;
  const height = 250;
  const centerX = width / 2;
  const centerY = height / 2;

  const displayAgents =
    agents.length > 0 ? agents : [{ id: 'idle-agent', count: 0, alert: false }];
  const displayTargets: TargetNode[] =
    targets.length > 0
      ? targets
      : [
          { id: 'llm:anthropic', label: 'Anthropic / OpenAI', kind: 'llm', calls: 0, blocked: 0, cost: 0 },
          { id: 'mcp:tools', label: 'MCP Tool Mesh', kind: 'mcp', calls: 0, blocked: 0, cost: 0 },
        ];

  return (
    <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/90 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xs font-bold uppercase tracking-[0.18em] text-cyan-300">
            Zero-Trust Interception Topology
          </h2>
          <p className="text-[11px] text-slate-400">
            Live agent swarm traffic routed through LEASH proxy firewall
          </p>
        </div>
        <div className="flex items-center gap-3 text-[11px]">
          <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-amber-300">
            REDACTED: {totalRedacted}
          </span>
          <span className="rounded border border-rose-500/40 bg-rose-500/10 px-2 py-0.5 text-rose-300">
            BLOCKED: {totalBlocked}
          </span>
          {pendingCount > 0 && (
            <span className="animate-pulse rounded border border-fuchsia-400 bg-fuchsia-500/20 px-2 py-0.5 font-bold text-fuchsia-200">
              HITL PARKED: {pendingCount}
            </span>
          )}
        </div>
      </div>

      <div className="overflow-x-auto rounded border border-slate-800/70 bg-[#05080f]">
        <svg viewBox={`0 0 ${width} ${height}`} className="h-[230px] w-full min-w-[540px]">
          <defs>
            <filter id="glow-cyan">
              <feGaussianBlur stdDeviation="2.5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          {/* Edges: Agents -> LEASH Core */}
          {displayAgents.map((a, i) => {
            const y = ((i + 1) * height) / (displayAgents.length + 1);
            const stroke = killed ? '#f43f5e' : a.alert ? '#f59e0b' : '#22d3ee';
            return (
              <g key={`ae-${a.id}`}>
                <path
                  d={`M 155 ${y} C 225 ${y}, 240 ${centerY}, ${centerX - 66} ${centerY}`}
                  fill="none"
                  stroke={stroke}
                  strokeOpacity={a.count > 0 ? 0.7 : 0.25}
                  strokeWidth={a.count > 0 ? 2 : 1.2}
                  strokeDasharray={a.count > 0 ? '6 4' : '3 5'}
                />
              </g>
            );
          })}

          {/* Edges: LEASH Core -> Targets */}
          {displayTargets.map((t, i) => {
            const y = ((i + 1) * height) / (displayTargets.length + 1);
            const stroke = t.blocked > 0 ? '#f43f5e' : t.kind === 'llm' ? '#38bdf8' : '#10b981';
            return (
              <g key={`te-${t.id}`}>
                <path
                  d={`M ${centerX + 66} ${centerY} C 440 ${centerY}, 455 ${y}, 515 ${y}`}
                  fill="none"
                  stroke={stroke}
                  strokeOpacity={t.calls > 0 ? 0.75 : 0.25}
                  strokeWidth={t.calls > 0 ? 2 : 1.2}
                />
              </g>
            );
          })}

          {/* Left Column: Agent Sessions */}
          {displayAgents.map((a, i) => {
            const y = ((i + 1) * height) / (displayAgents.length + 1);
            const shortId = a.id.length > 16 ? `${a.id.slice(0, 14)}…` : a.id;
            return (
              <g key={`an-${a.id}`} transform={`translate(18, ${y - 18})`}>
                <rect
                  width="137"
                  height="36"
                  rx="6"
                  fill="#0d1422"
                  stroke={a.alert ? '#f59e0b' : '#1e293b'}
                  strokeWidth="1.2"
                />
                <circle
                  cx="12"
                  cy="18"
                  r="3.5"
                  fill={a.count > 0 ? (a.alert ? '#f59e0b' : '#10b981') : '#475569'}
                />
                <text x="22" y="15" fill="#e2e8f0" fontSize="10" fontWeight="700">
                  {shortId}
                </text>
                <text x="22" y="28" fill="#64748b" fontSize="9">
                  {a.count} events
                </text>
              </g>
            );
          })}

          {/* Center Core: LEASH Firewall Node */}
          <g transform={`translate(${centerX - 66}, ${centerY - 40})`} filter="url(#glow-cyan)">
            <rect
              width="132"
              height="80"
              rx="10"
              fill={killed ? '#2a0912' : '#081826'}
              stroke={killed ? '#f43f5e' : pendingCount > 0 ? '#e879f9' : '#22d3ee'}
              strokeWidth="2"
            />
            <text
              x="66"
              y="28"
              textAnchor="middle"
              fill={killed ? '#fda4af' : '#67e8f9'}
              fontSize="12"
              fontWeight="900"
              letterSpacing="2"
            >
              LEASH CORE
            </text>
            <text x="66" y="46" textAnchor="middle" fill="#94a3b8" fontSize="9">
              {killed
                ? 'CIRCUIT OPEN (KILLED)'
                : pendingCount > 0
                  ? `PAUSED (${pendingCount} HITL)`
                  : 'INSPECTING TRAFFIC'}
            </text>
            <text x="66" y="64" textAnchor="middle" fill="#10b981" fontSize="9">
              DLP • LOOP • BUDGET
            </text>
          </g>

          {/* Right Column: LLM & MCP Destinations */}
          {displayTargets.map((t, i) => {
            const y = ((i + 1) * height) / (displayTargets.length + 1);
            const shortLabel = t.label.length > 18 ? `${t.label.slice(0, 16)}…` : t.label;
            const border =
              t.blocked > 0 ? '#f43f5e' : t.kind === 'llm' ? '#0284c7' : '#059669';
            return (
              <g key={`tn-${t.id}`} transform={`translate(515, ${y - 18})`}>
                <rect
                  width="148"
                  height="36"
                  rx="6"
                  fill="#0d1422"
                  stroke={border}
                  strokeWidth="1.2"
                />
                <text x="10" y="15" fill="#e2e8f0" fontSize="10" fontWeight="700">
                  {shortLabel}
                </text>
                <text x="10" y="28" fill="#94a3b8" fontSize="9">
                  {t.kind.toUpperCase()} • {t.calls}x
                  {t.cost > 0 ? ` • $${t.cost.toFixed(3)}` : ''}
                  {t.blocked > 0 ? ` • ${t.blocked} BLK` : ''}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}
