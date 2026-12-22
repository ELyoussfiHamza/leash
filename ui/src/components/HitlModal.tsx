import { useEffect, useState } from 'react';
import { Check, Clock, Edit3, ShieldAlert, XCircle } from 'lucide-react';
import type { PendingInterceptInfo } from '../types';

interface HitlModalProps {
  intercepts: PendingInterceptInfo[];
  onResolved: (interceptId: string) => void;
}

export function HitlModal({ intercepts, onResolved }: HitlModalProps) {
  const active = intercepts[0];
  const [argsText, setArgsText] = useState('');
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [remainingSecs, setRemainingSecs] = useState(0);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!active) return;
    setArgsText(JSON.stringify(active.arguments ?? {}, null, 2));
    setJsonError(null);

    const calcRemaining = () => {
      const createdMs = new Date(active.created_at).getTime();
      const deadlineMs = createdMs + active.timeout_secs * 1000;
      return Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
    };

    setRemainingSecs(calcRemaining());
    const timer = window.setInterval(() => {
      setRemainingSecs(calcRemaining());
    }, 500);
    return () => window.clearInterval(timer);
  }, [active?.intercept_id]);

  if (!active) return null;

  const submitDecision = async (decision: 'allow' | 'deny' | 'edit') => {
    let parsedEdited: unknown = undefined;
    if (decision === 'edit') {
      try {
        parsedEdited = JSON.parse(argsText);
        setJsonError(null);
      } catch (err) {
        setJsonError(err instanceof Error ? err.message : 'Invalid JSON');
        return;
      }
    }

    setSubmitting(true);
    try {
      const resp = await fetch(`/api/intercepts/${encodeURIComponent(active.intercept_id)}/resolve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision,
          ...(decision === 'edit' ? { edited_args: parsedEdited } : {}),
        }),
      });
      if (resp.ok) {
        onResolved(active.intercept_id);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
      <div className="w-full max-w-2xl overflow-hidden rounded-xl border-2 border-rose-500/80 bg-[#0a0f1a] shadow-[0_0_50px_rgba(244,63,94,0.35)]">
        {/* Alert Banner */}
        <div className="flex items-center justify-between border-b border-rose-500/40 bg-rose-950/50 px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-5 w-5 animate-pulse text-rose-400" />
            <div>
              <div className="text-xs font-black tracking-[0.2em] text-rose-300">
                HITL INTERCEPT PAUSED // ACTION REQUIRED
              </div>
              <div className="text-[11px] text-rose-200/80">
                Rule: <strong>{active.rule_name}</strong> • Session: {active.session_id}
                {intercepts.length > 1 ? ` (+${intercepts.length - 1} queued)` : ''}
              </div>
            </div>
          </div>

          <div
            className={`flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-black tabular-nums ${
              remainingSecs <= 15
                ? 'border-rose-400 bg-rose-500/30 text-rose-100'
                : 'border-amber-400/60 bg-amber-500/15 text-amber-200'
            }`}
          >
            <Clock className="h-3.5 w-3.5" />
            {remainingSecs}s
          </div>
        </div>

        {/* Body */}
        <div className="space-y-4 p-5">
          <div className="grid grid-cols-1 gap-3 rounded-lg border border-slate-800 bg-[#060911] p-3 text-xs sm:grid-cols-2">
            <div>
              <span className="text-slate-400">Tool:</span>{' '}
              <span className="font-bold text-cyan-300">{active.tool_name}</span>
            </div>
            <div>
              <span className="text-slate-400">Transport:</span>{' '}
              <span className="text-slate-200">{active.transport}</span>
            </div>
            <div className="sm:col-span-2">
              <span className="text-slate-400">Reason:</span>{' '}
              <span className="text-amber-200">{active.reason}</span>
            </div>
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between text-[11px]">
              <label htmlFor="hitl-args-editor" className="font-bold uppercase tracking-wider text-slate-300">
                Intercepted JSON Arguments (Editable)
              </label>
              <span className="text-slate-500">Fail-closed DENY on timeout</span>
            </div>
            <textarea
              id="hitl-args-editor"
              value={argsText}
              onChange={(e) => {
                setArgsText(e.target.value);
                setJsonError(null);
              }}
              rows={8}
              spellCheck={false}
              className="w-full rounded-lg border border-slate-700 bg-[#04060b] p-3 font-mono text-xs text-emerald-300 focus:border-cyan-400 focus:outline-none"
            />
            {jsonError && (
              <div className="mt-1 text-xs text-rose-400">JSON syntax error: {jsonError}</div>
            )}
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center justify-end gap-2.5 border-t border-slate-800 pt-4">
            <button
              type="button"
              disabled={submitting}
              onClick={() => submitDecision('deny')}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-rose-500/80 bg-rose-600/20 px-4 py-2 text-xs font-black tracking-wider text-rose-200 transition hover:bg-rose-600 hover:text-white disabled:opacity-50"
            >
              <XCircle className="h-4 w-4" />
              [DENY]
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => submitDecision('edit')}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-amber-400/80 bg-amber-500/20 px-4 py-2 text-xs font-black tracking-wider text-amber-200 transition hover:bg-amber-500 hover:text-slate-950 disabled:opacity-50"
            >
              <Edit3 className="h-4 w-4" />
              [EDIT &amp; ALLOW]
            </button>
            <button
              type="button"
              disabled={submitting}
              onClick={() => submitDecision('allow')}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-emerald-400 bg-emerald-500/20 px-4 py-2 text-xs font-black tracking-wider text-emerald-200 transition hover:bg-emerald-500 hover:text-slate-950 disabled:opacity-50"
            >
              <Check className="h-4 w-4" />
              [ALLOW]
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
