import { useState } from "react";
import ScoreBar from "./ScoreBar";
import BreakdownPanel from "./BreakdownPanel";
import { pct, verdictStyle } from "../theme";

export default function ResultCard({ result, onReset }) {
  const [showBreakdown, setShowBreakdown] = useState(true);
  const v = verdictStyle(result.verdict);
  const urlOnly = result.layers_used === 1;
  const unresolved = result.dns_resolved === false;
  const partial = result.layers_used < 3;
  const scoreLabel = urlOnly
    ? "URL-only score"
    : `Partial score (${result.layers_used} of 3 layers)`;

  const layers = [
    {
      key: "url",
      label: "URL Analysis",
      icon: "🔗",
      score: result.scores?.url_score,
      weight: result.effective_weights?.url ?? result.weights?.url,
      color: v.bar,
      note: result.layers_available?.url === false
        ? "ML layer unavailable"
        : undefined,
    },
    {
      key: "behavior",
      label: "Behavior Analysis",
      icon: "🌐",
      score: result.scores?.behavior_score,
      weight: result.effective_weights?.behavior ?? result.weights?.behavior,
      color: v.bar,
      note: result.layers_available?.behavior === false
        ? "Headless browser not available"
        : undefined,
    },
    {
      key: "visual",
      label: "Visual Match",
      icon: "👁️",
      score: result.scores?.visual_score,
      weight: result.effective_weights?.visual ?? result.weights?.visual,
      color: v.bar,
      note:
        result.layers_available?.visual === false
          ? (result.visual_match?.status === "no_reference_db"
              ? "Reference screenshot DB not built"
              : "Visual layer unavailable")
          : result.visual_note || undefined,
    },
  ];

  return (
    <div className="animate-fade-up space-y-4">
      {/* ---- verdict header ---- */}
      <div className={`card overflow-hidden border ${v.border}`}>
        <div className={`${v.bg} px-5 sm:px-6 py-5`}>
          <div className="flex items-start gap-4">
            <span className="text-4xl leading-none shrink-0">{v.icon}</span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`chip ${v.badge} text-sm font-semibold px-3 py-1`}
                >
                  {pct(result.confidence)} {v.label}
                </span>
                {result.whitelisted && (
                  <span className="chip bg-blue-100 text-blue-800 border-blue-300">
                    whitelisted domain
                  </span>
                )}
                {partial && (
                  <span className="chip bg-slate-100 text-slate-700 border-slate-300">
                    {scoreLabel}
                  </span>
                )}
              </div>
              <p className={`mt-2 text-sm font-medium ${v.text}`}>
                {v.message}
              </p>
              <p className="mt-0.5 text-xs text-slate-500 break-all">
                {result.url}
              </p>
            </div>
            <div className="text-right shrink-0 hidden sm:block">
              <div className="text-3xl font-bold tabular-nums text-slate-900">
                {pct(result.confidence)}
              </div>
              <div className="text-[11px] text-slate-500">
                {partial ? scoreLabel : "composite risk"}
              </div>
            </div>
          </div>
        </div>

        {/* ---- per-layer score bars ---- */}
        <div className="px-5 sm:px-6 py-5 space-y-4">
          {layers.map((layer) => (
            <ScoreBar key={layer.key} {...layer} />
          ))}

          <div className="pt-1 flex flex-wrap items-center justify-between gap-2
                          text-[11px] text-slate-400">
            <span>
              Fusion: 0.40 × URL + 0.40 × Behavior + 0.20 × Visual
            </span>
            <span className="tabular-nums">
              {result.latency_ms != null && `${(result.latency_ms / 1000).toFixed(2)}s`}
              {" · "}
              {result.model?.model_version || "model"}
            </span>
          </div>
        </div>
      </div>

      {/* ---- why this verdict ---- */}
      {result.explanations?.length > 0 && (
        <div className="card p-5">
          <h3 className="text-sm font-semibold text-slate-800 mb-3">
            Why this verdict
          </h3>
          <ul className="space-y-2">
            {result.explanations.map((reason, i) => (
              <li key={i} className="flex gap-2.5 text-sm text-slate-600">
                <span className={`mt-1.5 h-1.5 w-1.5 rounded-full shrink-0 ${v.bar}`} />
                <span>{reason}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* ---- warnings ---- */}
      {(Object.keys(result.layer_errors || {}).length > 0 ||
        result.partial_analysis) && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3">
          <p className="text-xs font-medium text-amber-900 mb-1">
            {result.layers_used === 0
              ? "Analysis unavailable"
              : unresolved
              ? "Domain did not resolve - URL-only score"
              : "Partial analysis - some layers were unavailable"}
          </p>
          {unresolved && (
            <p className="text-[11px] text-amber-800 mb-1.5">
              The domain did not resolve, so only the URL structure was
              analysed. Treat this as a URL-only score, not a full page
              analysis.
            </p>
          )}
          {result.analysis_note && (
            <p className="text-[11px] text-amber-800 mb-1.5">
              {result.analysis_note}
            </p>
          )}
          <ul className="space-y-0.5">
            {Object.entries(result.layer_errors || {}).map(([layer, message]) => (
              <li key={layer} className="text-[11px] text-amber-800">
                <span className="font-mono">{layer}</span>: {message}
              </li>
            ))}
          </ul>
          {result.layers_used > 0 && (
            <p className="text-[11px] text-amber-700 mt-1.5">
              Remaining layer weights were renormalised so the score stays valid.
            </p>
          )}
        </div>
      )}

      {/* ---- detailed breakdown ---- */}
      <div className="card overflow-hidden">
        <button
          onClick={() => setShowBreakdown((s) => !s)}
          className="w-full flex items-center justify-between px-5 py-3.5
                     hover:bg-slate-50 transition-colors"
        >
          <span className="text-sm font-semibold text-slate-800">
            Detailed breakdown
          </span>
          <span className="text-xs text-slate-400">
            {showBreakdown ? "▾ collapse" : "▸ expand"}
          </span>
        </button>
        {showBreakdown && <BreakdownPanel result={result} />}
      </div>

      <div className="flex justify-center pt-1">
        <button onClick={onReset} className="btn-ghost">
          ← Analyze another URL
        </button>
      </div>
    </div>
  );
}
