import { lazy, Suspense, useState } from "react";
import { motion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  Braces,
  ChevronDown,
  ChevronUp,
  Clock3,
  Eye,
  FileText,
  Globe2,
  Link2,
  RotateCcw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import ScoreBar from "./ScoreBar";
import VerdictGlyph from "./VerdictGlyph";
import { CountUp } from "./ui/count-up";
import { pct, verdictStyle } from "../theme";
import { cn } from "../lib/utils";

const BreakdownPanel = lazy(() => import("./BreakdownPanel"));

export default function ResultCard({ result, onReset, onViewReport }) {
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
      label: "URL analysis",
      icon: Link2,
      accent: "#22D3EE",
      score: result.scores?.url_score,
      weight: result.effective_weights?.url ?? result.weights?.url,
      available: result.layers_available?.url !== false,
      note:
        result.layers_available?.url === false
          ? "ML layer unavailable"
          : undefined,
    },
    {
      key: "behavior",
      label: "Behavior analysis",
      icon: Globe2,
      accent: "#A78BFA",
      score: result.scores?.behavior_score,
      weight: result.effective_weights?.behavior ?? result.weights?.behavior,
      available: result.layers_available?.behavior !== false,
      note:
        result.layers_available?.behavior === false
          ? "Headless browser not available"
          : undefined,
    },
    {
      key: "visual",
      label: "Visual match",
      icon: Eye,
      accent: "#F472B6",
      score: result.scores?.visual_score,
      weight: result.effective_weights?.visual ?? result.weights?.visual,
      available: result.layers_available?.visual !== false,
      note:
        result.layers_available?.visual === false
          ? result.visual_match?.status === "no_reference_db"
            ? "Reference screenshot DB not built"
            : "Visual layer unavailable"
          : result.visual_note || undefined,
    },
  ];

  const hasWarnings =
    Object.keys(result.layer_errors || {}).length > 0 ||
    result.partial_analysis ||
    unresolved;

  return (
    <motion.div
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45 }}
      className="space-y-5"
    >
      {/* ---- verdict header ---- */}
      <div className="relative overflow-hidden rounded-3xl border border-white/[0.08] bg-white/[0.025]">
        <div
          className="pointer-events-none absolute inset-x-0 top-0 h-64 opacity-40 blur-3xl"
          style={{
            background: `radial-gradient(ellipse at 30% 0%, ${v.hex}66, transparent 62%)`,
          }}
        />

        <div className="relative p-5 sm:p-7">
          <div className="flex flex-col gap-6 sm:flex-row sm:items-center">
            <div
              className="relative flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl border"
              style={{
                borderColor: `${v.hex}55`,
                backgroundColor: `${v.hex}14`,
              }}
            >
              <VerdictGlyph
                verdict={result.verdict}
                className="h-8 w-8"
                style={{ color: v.hex }}
              />
              <span
                className="absolute inset-0 animate-ping rounded-2xl border opacity-20"
                style={{ borderColor: v.hex }}
              />
            </div>

            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[10px] font-semibold uppercase tracking-[0.22em] text-slate-500">
                  Verdict
                </span>
                {result.whitelisted && (
                  <span className="chip border-cyan-400/25 bg-cyan-400/10 text-cyan-300">
                    <ShieldCheck className="h-3 w-3" />
                    whitelisted domain
                  </span>
                )}
                {partial && (
                  <span className="chip border-amber-400/25 bg-amber-400/10 text-amber-300">
                    {scoreLabel}
                  </span>
                )}
              </div>

              <h2
                className="mt-1 font-display text-3xl font-semibold tracking-tight sm:text-4xl"
                style={{ color: v.hex }}
              >
                {v.label}
              </h2>
              <p className="mt-1 text-sm text-slate-400">{v.message}</p>
              <p className="mt-3 break-all font-mono text-[11px] leading-5 text-slate-500">
                {result.url}
              </p>
            </div>

            <ConfidenceGauge
              value={Number(result.confidence) || 0}
              color={v.hex}
              label={partial ? scoreLabel : "composite risk"}
            />
          </div>
        </div>

        {/* ---- per-layer score bars ---- */}
        <div className="relative space-y-5 border-t border-white/[0.06] p-5 sm:p-7">
          {layers.map(({ key, ...layer }) => (
            <ScoreBar key={key} {...layer} />
          ))}

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-white/[0.05] pt-3 text-[10px] text-slate-500">
            <span className="flex items-center gap-1.5">
              <Activity className="h-3 w-3 text-cyan-400/70" />
              Fusion: 0.40 × URL + 0.40 × Behavior + 0.20 × Visual
            </span>
            {result.latency_ms != null && (
              <span className="flex items-center gap-1 tabular-nums">
                <Clock3 className="h-3 w-3" />
                {(result.latency_ms / 1000).toFixed(2)}s
              </span>
            )}
            <span className="ml-auto font-mono">
              {result.model?.model_version || "model"}
            </span>
          </div>
        </div>
      </div>

      {/* ---- why this verdict ---- */}
      {result.explanations?.length > 0 && (
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.08 }}
          className="glass p-5"
        >
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-cyan-300" />
            <h3 className="font-display text-sm font-semibold text-white">
              Why this verdict
            </h3>
          </div>
          <ul className="mt-3 space-y-2.5">
            {result.explanations.map((reason, index) => (
              <motion.li
                key={index}
                initial={{ opacity: 0, x: -6 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ delay: 0.12 + index * 0.06 }}
                className="flex gap-2.5 text-xs leading-5 text-slate-300"
              >
                <span
                  className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full"
                  style={{ backgroundColor: v.hex }}
                />
                <span>{reason}</span>
              </motion.li>
            ))}
          </ul>
        </motion.div>
      )}

      {/* ---- warnings ---- */}
      {hasWarnings && (
        <div className="rounded-2xl border border-amber-400/20 bg-amber-500/[0.05] p-4">
          <p className="flex items-center gap-2 text-xs font-medium text-amber-200">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-300" />
            {result.layers_used === 0
              ? "Analysis unavailable"
              : unresolved
              ? "Domain did not resolve — URL-only score"
              : "Partial analysis — some layers were unavailable"}
          </p>
          {unresolved && (
            <p className="mt-1.5 text-[11px] leading-5 text-amber-200/70">
              The domain did not resolve, so only the URL structure was
              analysed. Treat this as a URL-only score, not a full page
              analysis.
            </p>
          )}
          {result.analysis_note && (
            <p className="mt-1.5 text-[11px] leading-5 text-amber-200/70">
              {result.analysis_note}
            </p>
          )}
          <ul className="mt-1.5 space-y-0.5">
            {Object.entries(result.layer_errors || {}).map(
              ([layer, message]) => (
                <li
                  key={layer}
                  className="text-[11px] leading-5 text-amber-200/70"
                >
                  <span className="font-mono text-amber-300/90">{layer}</span>:{" "}
                  {message}
                </li>
              )
            )}
          </ul>
          {result.layers_used > 0 && (
            <p className="mt-1.5 text-[10px] text-amber-200/60">
              Remaining layer weights were renormalised so the score stays
              valid.
            </p>
          )}
        </div>
      )}

      {/* ---- detailed breakdown ---- */}
      <div className="glass overflow-hidden">
        <button
          onClick={() => setShowBreakdown((value) => !value)}
          className="flex w-full items-center justify-between px-5 py-4 transition-colors hover:bg-white/[0.03]"
        >
          <span className="flex items-center gap-2 font-display text-sm font-semibold text-white">
            <Braces className="h-4 w-4 text-cyan-300" />
            Detailed breakdown
          </span>
          <span className="flex items-center gap-1.5 text-[10px] uppercase tracking-[0.14em] text-slate-500">
            {showBreakdown ? "collapse" : "expand"}
            {showBreakdown ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
          </span>
        </button>
        {showBreakdown && (
          <Suspense
            fallback={
              <div className="border-t border-white/[0.06] p-5 text-xs text-slate-500">
                Loading breakdown…
              </div>
            }
          >
            <BreakdownPanel result={result} />
          </Suspense>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
        {onViewReport && (
          <button onClick={onViewReport} className="btn-primary">
            <FileText className="h-4 w-4" />
            View report
          </button>
        )}
        <button onClick={onReset} className="btn-ghost">
          <RotateCcw className="h-3.5 w-3.5" />
          Analyze another URL
        </button>
      </div>
    </motion.div>
  );
}

function ConfidenceGauge({ value, color, label }) {
  const clamped = Math.min(Math.max(value, 0), 1);
  const radius = 52;
  const circumference = 2 * Math.PI * radius;

  return (
    <div className="relative h-32 w-32 shrink-0 self-center sm:h-36 sm:w-36">
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle
          cx="60"
          cy="60"
          r={radius}
          fill="none"
          stroke="rgba(255,255,255,0.06)"
          strokeWidth="8"
        />
        <motion.circle
          cx="60"
          cy="60"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset: circumference * (1 - clamped) }}
          transition={{ duration: 1.25, ease: [0.22, 1, 0.36, 1] }}
          style={{ filter: `drop-shadow(0 0 7px ${color}66)` }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <CountUp
          to={clamped * 100}
          duration={1.3}
          suffix="%"
          className="font-display text-3xl font-semibold text-white"
        />
        <span className="mt-0.5 max-w-[86px] text-center text-[9px] uppercase leading-3 tracking-[0.14em] text-slate-500">
          {label}
        </span>
      </div>
    </div>
  );
}
