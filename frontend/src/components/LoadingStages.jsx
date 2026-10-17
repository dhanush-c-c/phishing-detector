import { useEffect, useState } from "react";

// The three pipeline stages shown while an analysis is in flight (PRD 9.1).
const STAGES = [
  { key: "url", label: "Analyzing URL structure", icon: "🔗", ms: 900 },
  { key: "behavior", label: "Scanning page behavior", icon: "🌐", ms: 3500 },
  { key: "visual", label: "Comparing visual fingerprint", icon: "👁️", ms: 3500 },
];

export default function LoadingStages({ options = {} }) {
  const stages = STAGES.filter((s) => {
    if (s.key === "visual" && options.skip_visual) return false;
    if (s.key === "behavior" && options.skip_behavior) return false;
    return true;
  });

  const [active, setActive] = useState(0);

  useEffect(() => {
    let index = 0;
    const timers = [];
    // Advance through the stages; the last one stays active until the
    // request resolves and this component unmounts.
    for (let i = 1; i < stages.length; i++) {
      index += stages[i - 1].ms;
      timers.push(setTimeout(() => setActive(i), index));
    }
    return () => timers.forEach(clearTimeout);
  }, [stages.length]);

  return (
    <div className="card p-6 animate-fade-up">
      <div className="flex items-center gap-3 mb-5">
        <span className="relative flex h-3 w-3">
          <span className="absolute inline-flex h-full w-full rounded-full
                           bg-brand-500 opacity-75 animate-pulse-ring" />
          <span className="relative inline-flex rounded-full h-3 w-3 bg-brand-600" />
        </span>
        <p className="text-sm font-medium text-slate-700">
          Running multi-layer analysis…
        </p>
      </div>

      <ol className="space-y-3">
        {stages.map((stage, i) => {
          const state = i < active ? "done" : i === active ? "active" : "pending";
          return (
            <li key={stage.key} className="flex items-center gap-3">
              <span
                className={`flex items-center justify-center w-7 h-7 rounded-full
                  text-xs border transition-colors ${
                    state === "done"
                      ? "bg-emerald-50 border-emerald-300 text-emerald-700"
                      : state === "active"
                      ? "bg-brand-50 border-brand-300 text-brand-700"
                      : "bg-slate-50 border-slate-200 text-slate-400"
                  }`}
              >
                {state === "done" ? "✓" : stage.icon}
              </span>
              <span
                className={`text-sm transition-colors ${
                  state === "pending"
                    ? "text-slate-400"
                    : state === "active"
                    ? "text-slate-900 font-medium"
                    : "text-slate-500"
                }`}
              >
                {stage.label}
                {state === "active" && (
                  <span className="inline-block ml-1 animate-pulse">…</span>
                )}
              </span>
            </li>
          );
        })}
      </ol>

      <p className="mt-5 text-xs text-slate-400">
        A headless browser is loading the page — this typically takes 5–15s.
      </p>
    </div>
  );
}
