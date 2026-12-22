import { Activity, Flame, Power, RotateCcw, Wifi, WifiOff } from 'lucide-react';
import type { SystemStatus } from '../types';

interface TopBarProps {
  status: SystemStatus;
  connected: boolean;
  onKillAll: () => void;
  onResetKill: () => void;
  busyKill: boolean;
}

export function TopBar({
  status,
  connected,
  onKillAll,
  onResetKill,
  busyKill,
}: TopBarProps) {
  const budgetPct =
    status.budget_usd > 0 ? Math.min(100, (status.total_cost_usd / status.budget_usd) * 100) : 0;

  const barColor =
    budgetPct >= 100
      ? 'bg-rose-500 shadow-[0_0_12px_rgba(244,63,94,0.8)]'
      : budgetPct >= 80
        ? 'bg-amber-400 shadow-[0_0_10px_rgba(251,191,36,0.6)]'
        : 'bg-cyan-400 shadow-[0_0_10px_rgba(34,211,238,0.6)]';

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#070b13]/95 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-4 px-5 py-3">
        {/* Brand & WS Link */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 rounded border border-cyan-500/50 bg-cyan-500/10 px-2.5 py-1 shadow-[0_0_18px_rgba(34,211,238,0.18)]">
            <img src="/favicon.svg" alt="LEASH" className="h-5 w-5" />
            <span className="text-sm font-black tracking-[0.22em] text-cyan-300">LEASH</span>
          </div>
          <div className="hidden sm:block">
            <div className="text-xs font-bold tracking-wider text-slate-200">
              MISSION CONTROL // FLIGHT RECORDER
            </div>
            <div className="flex items-center gap-2 text-[11px] text-slate-400">
              <span>{status.bind_addr}</span>
              <span>•</span>
              <span
                className={`inline-flex items-center gap-1 font-semibold ${
                  connected ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {connected ? <Wifi className="h-3 w-3" /> : <WifiOff className="h-3 w-3" />}
                {connected ? 'TELEMETRY LIVE' : 'RECONNECTING...'}
              </span>
            </div>
          </div>
        </div>

        {/* Live Telemetry Counters */}
        <div className="flex flex-1 flex-wrap items-center justify-center gap-5 lg:justify-end">
          {/* Live Burn Ticker */}
          <div className="flex items-center gap-3 rounded-md border border-slate-800 bg-[#0b101b] px-3.5 py-1.5">
            <Flame className="h-4 w-4 text-amber-400" />
            <div>
              <div className="text-[10px] uppercase tracking-widest text-slate-400">Live Burn</div>
              <div className="flex items-baseline gap-2">
                <span className="text-base font-bold tabular-nums text-cyan-300">
                  ${status.total_cost_usd.toFixed(4)}
                </span>
                <span className="text-[11px] tabular-nums text-amber-300/90">
                  +${status.burn_rate_per_min.toFixed(4)}/min
                </span>
              </div>
            </div>
          </div>

          {/* Active Sessions */}
          <div className="flex items-center gap-2.5 rounded-md border border-slate-800 bg-[#0b101b] px-3.5 py-1.5">
            <Activity className="h-4 w-4 text-emerald-400" />
            <div>
              <div className="text-[10px] uppercase tracking-widest text-slate-400">Sessions</div>
              <div className="text-base font-bold tabular-nums text-emerald-300">
                {status.active_sessions}
              </div>
            </div>
          </div>

          {/* Budget Progress Bar */}
          <div className="min-w-[200px] max-w-[260px] flex-1 rounded-md border border-slate-800 bg-[#0b101b] px-3.5 py-1.5">
            <div className="mb-1 flex items-center justify-between text-[10px] uppercase tracking-wider">
              <span className="text-slate-400">Budget Cap</span>
              <span className="tabular-nums text-slate-200">
                {budgetPct.toFixed(1)}% / ${status.budget_usd.toFixed(2)}
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-900">
              <div
                className={`h-full transition-all duration-300 ${barColor}`}
                style={{ width: `${budgetPct}%` }}
              />
            </div>
          </div>

          {/* KILL ALL Emergency Switch */}
          {status.killed ? (
            <button
              type="button"
              onClick={onResetKill}
              disabled={busyKill}
              className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-amber-400 bg-amber-500/20 px-4 py-2 text-xs font-black tracking-widest text-amber-200 shadow-[0_0_20px_rgba(245,158,11,0.3)] transition hover:bg-amber-500/30 disabled:opacity-50"
            >
              <RotateCcw className="h-4 w-4" />
              HALTED // RESET
            </button>
          ) : (
            <button
              type="button"
              onClick={onKillAll}
              disabled={busyKill}
              className="inline-flex cursor-pointer items-center gap-2 rounded-md border border-rose-500 bg-rose-600 px-4 py-2 text-xs font-black tracking-widest text-white shadow-[0_0_22px_rgba(244,63,94,0.55)] transition hover:bg-rose-500 active:scale-95 disabled:opacity-50"
            >
              <Power className="h-4 w-4" />
              KILL ALL
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
