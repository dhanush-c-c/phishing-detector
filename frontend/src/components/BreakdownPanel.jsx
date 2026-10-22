import { useState } from "react";
import { motion } from "framer-motion";
import {
  ClipboardList,
  Eye,
  Globe2,
  Link2,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { pct, severityStyle, verdictStyle } from "../theme";
import { cn } from "../lib/utils";

const TABS = [
  { key: "url", label: "URL Intelligence", shortLabel: "URL", icon: Link2 },
  { key: "behavior", label: "Page Behavior", shortLabel: "Behavior", icon: Globe2 },
  { key: "visual", label: "Visual Similarity", shortLabel: "Visual", icon: Eye },
  {
    key: "technical",
    label: "Technical Details",
    shortLabel: "Technical",
    icon: ClipboardList,
  },
];

const tooltipStyle = {
  backgroundColor: "#0b1220",
  border: "1px solid rgba(255,255,255,0.1)",
  borderRadius: 8,
  fontSize: 11,
  color: "#e2e8f0",
};

export default function BreakdownPanel({ result }) {
  const [tab, setTab] = useState("url");

  return (
    <div className="border-t border-white/[0.06]">
      <div className="flex overflow-x-auto scroll-thin border-b border-white/[0.06] px-2">
        {TABS.map((item) => {
          const Icon = item.icon;
          const active = tab === item.key;
          return (
            <button
              key={item.key}
              onClick={() => setTab(item.key)}
              className={cn(
                "relative shrink-0 px-3.5 py-3 text-[11px] font-medium transition-colors",
                active
                  ? "text-cyan-200"
                  : "text-slate-500 hover:text-slate-200"
              )}
            >
              <span className="relative z-10 flex items-center gap-1.5">
                <Icon className="h-3.5 w-3.5" />
                <span className="sm:hidden">{item.shortLabel}</span>
                <span className="hidden sm:inline">{item.label}</span>
              </span>
              {active && (
                <motion.span
                  layoutId="breakdown-tab"
                  className="absolute inset-x-1 bottom-0 h-px bg-gradient-to-r from-transparent via-cyan-400 to-transparent"
                  transition={{ type: "spring", stiffness: 500, damping: 40 }}
                />
              )}
            </button>
          );
        })}
      </div>

      <div className="p-5">
        {tab === "url" && <UrlTab result={result} />}
        {tab === "behavior" && <BehaviorTab result={result} />}
        {tab === "visual" && <VisualTab result={result} />}
        {tab === "technical" && <TechnicalTab result={result} />}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------------- URL ---- */

function UrlTab({ result }) {
  const signals = result.url_signals || [];
  const features = result.url_features || {};
  const entries = Object.entries(features);

  if (!signals.length && !entries.length) {
    return (
      <p className="text-xs leading-6 text-slate-500">
        No URL features returned. Enable “Return all 48 features” to see the
        full feature dump.
      </p>
    );
  }

  const chartData = signals.map((signal) => {
    const raw = signal.feature.replace(/_/g, " ");
    return {
      name: raw.length > 22 ? `${raw.slice(0, 21)}…` : raw,
      value: signal.contribution ?? signal.importance ?? 0,
    };
  });

  return (
    <div className="space-y-5">
      <div>
        <h4 className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">
          Top contributing signals
        </h4>
        {chartData.length > 0 && (
          <div className="mt-2 h-44 rounded-xl border border-white/[0.05] bg-black/20 p-2">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={chartData}
                layout="vertical"
                margin={{ top: 0, right: 16, bottom: 0, left: 8 }}
              >
                <XAxis type="number" hide />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={175}
                  tick={{ fontSize: 10, fill: "#94a3b8" }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  formatter={(value) => [
                    Number(value).toFixed(4),
                    "contribution",
                  ]}
                  contentStyle={tooltipStyle}
                  labelStyle={{ color: "#94a3b8" }}
                  itemStyle={{ color: "#67e8f9" }}
                  cursor={{ fill: "rgba(255,255,255,0.03)" }}
                />
                <Bar dataKey="value" radius={[0, 4, 4, 0]} barSize={12}>
                  {chartData.map((_, index) => (
                    <Cell
                      key={index}
                      fill={index === 0 ? "#22d3ee" : "#8b5cf6"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        <div className="mt-3 space-y-1.5">
          {signals.map((signal) => (
            <div
              key={signal.feature}
              className="flex items-center justify-between gap-3 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2 text-xs"
            >
              <code className="font-mono text-slate-300">
                {signal.feature}
              </code>
              <span className="text-slate-500 tabular-nums">
                = {String(signal.value)}
                <span className="mx-1.5 text-slate-700">|</span>
                imp {Number(signal.importance).toFixed(4)}
              </span>
            </div>
          ))}
        </div>
      </div>

      {entries.length > 0 && (
        <div>
          <h4 className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">
            All {entries.length} extracted features
          </h4>
          <div className="mt-2 grid max-h-64 grid-cols-2 gap-1.5 overflow-y-auto scroll-thin pr-1 sm:grid-cols-3">
            {entries.map(([key, value]) => (
              <div
                key={key}
                className={cn(
                  "rounded-lg border px-2.5 py-1.5 text-[10px]",
                  value
                    ? "border-amber-400/20 bg-amber-400/[0.05]"
                    : "border-white/[0.05] bg-white/[0.02]"
                )}
              >
                <div className="truncate text-slate-500" title={key}>
                  {key}
                </div>
                <div
                  className={cn(
                    "font-mono font-medium",
                    value ? "text-amber-300" : "text-slate-600"
                  )}
                >
                  {typeof value === "number"
                    ? Number(value.toFixed(4))
                    : String(value)}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/* ----------------------------------------------------------- Behavior ---- */

function BehaviorTab({ result }) {
  const signals = result.behavioral_signals || [];
  const raw = result.behavioral_raw || {};
  const triggered = signals.filter((signal) => signal.triggered);

  return (
    <div className="space-y-5">
      <div className="flex items-center gap-2 text-[11px] text-slate-500">
        <span className="font-semibold text-white">{triggered.length}</span>
        of {signals.length} signals triggered
        {raw.latency_ms != null && (
          <span className="ml-auto tabular-nums">
            {(raw.latency_ms / 1000).toFixed(2)}s
          </span>
        )}
      </div>

      <div className="space-y-2">
        {signals.map((signal) => {
          const severity = severityStyle(signal.severity);
          return (
            <div
              key={signal.signal}
              className={cn(
                "rounded-lg border px-3 py-2.5",
                signal.triggered
                  ? "border-orange-400/20 bg-orange-400/[0.05]"
                  : "border-white/[0.06] bg-white/[0.02]"
              )}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={
                    signal.triggered ? "text-orange-400" : "text-slate-600"
                  }
                >
                  {signal.triggered ? "●" : "○"}
                </span>
                <span
                  className={cn(
                    "text-xs font-medium",
                    signal.triggered ? "text-white" : "text-slate-400"
                  )}
                >
                  {signal.label}
                </span>
                <span className={cn("chip", severity.cls)}>
                  {severity.label}
                </span>
                <span className="ml-auto text-[10px] tabular-nums text-slate-600">
                  w {Number(signal.weight || 0).toFixed(2)}
                </span>
              </div>
              <p className="ml-5 mt-0.5 text-[10px] leading-4 text-slate-500">
                {signal.detail}
              </p>
            </div>
          );
        })}
      </div>

      <div className="space-y-0.5 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2.5 text-[10px]">
        <Row label="Final URL" value={raw.final_url} mono />
        <Row label="HTTP status" value={raw.http_status} />
        <Row label="Server" value={raw.server || "—"} />
        <Row label="Certificate issuer" value={raw.cert_issuer || "—"} />
        <Row
          label="Certificate age"
          value={
            raw.cert_age_days >= 0 ? `${raw.cert_age_days} days` : "—"
          }
        />
        <Row label="Redirect hops" value={raw.redirect_hops} />
        <Row
          label="External resource ratio"
          value={
            raw.external_resource_ratio_value != null
              ? raw.external_resource_ratio_value
              : "—"
          }
        />
        {raw.browser_error && (
          <Row label="Browser" value={raw.browser_error} />
        )}
      </div>
    </div>
  );
}

function Row({ label, value, mono }) {
  return (
    <div className="flex justify-between gap-3">
      <span className="text-slate-500">{label}</span>
      <span
        className={cn(
          "break-all text-right text-slate-300",
          mono && "font-mono"
        )}
      >
        {value ?? "—"}
      </span>
    </div>
  );
}

/* ------------------------------------------------------------- Visual ---- */

function VisualTab({ result }) {
  const visual = result.visual_match || {};
  const matches = visual.matches || [];
  const v = verdictStyle(result.verdict);

  if (visual.status && visual.status !== "ok") {
    const messages = {
      no_reference_db:
        "The reference screenshot database is empty. Build it with " +
        "`python scripts/build_reference_db.py` to enable visual matching.",
      capture_failed:
        "Could not capture a screenshot of the target page (load timeout).",
      browser_unavailable:
        "The headless browser is unavailable, so no screenshot was taken.",
      screenshot_missing: "Screenshot file was not found.",
    };
    return (
      <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-4 py-3">
        <p className="text-xs font-medium text-slate-300">
          Visual layer not available
        </p>
        <p className="mt-1 text-[10px] leading-4 text-slate-500">
          {messages[visual.status] || `Status: ${visual.status}`}
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3">
        <Metric
          label="Combined score"
          value={pct(visual.visual_score)}
          accent
        />
        <Metric
          label="Matched brand"
          value={visual.matched_brand || "no match"}
        />
        <Metric label="ORB ratio" value={pct(visual.orb_ratio)} />
        <Metric label="SSIM" value={pct(visual.ssim)} />
      </div>

      <div className="text-[10px] text-slate-500">
        Compared against {visual.reference_count ?? 0} reference screenshots
        {visual.target_keypoints != null && (
          <> · {visual.target_keypoints} ORB keypoints detected on target</>
        )}
      </div>

      {matches.length > 0 && (
        <div>
          <h4 className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">
            Closest reference matches
          </h4>
          <div className="mt-2 space-y-2">
            {matches.map((match, index) => (
              <div key={match.brand} className="flex items-center gap-3">
                <span className="w-24 shrink-0 truncate text-xs capitalize text-slate-400">
                  {match.brand}
                </span>
                <div className="h-2 flex-1 overflow-hidden rounded-full bg-white/[0.06]">
                  <div
                    className={cn(
                      "h-2 rounded-full",
                      index === 0 ? v.bar : "bg-slate-500"
                    )}
                    style={{
                      width: `${Math.min(match.combined * 100, 100)}%`,
                    }}
                  />
                </div>
                <span className="w-12 text-right text-[10px] tabular-nums text-slate-400">
                  {pct(match.combined)}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function Metric({ label, value, accent }) {
  return (
    <div
      className={cn(
        "rounded-lg border px-3 py-2",
        accent
          ? "border-cyan-400/20 bg-cyan-400/[0.06]"
          : "border-white/[0.06] bg-white/[0.02]"
      )}
    >
      <div className="text-[9px] uppercase tracking-[0.12em] text-slate-500">
        {label}
      </div>
      <div
        className={cn(
          "mt-0.5 text-sm font-semibold capitalize",
          accent ? "text-cyan-200" : "text-slate-200"
        )}
      >
        {value ?? "—"}
      </div>
    </div>
  );
}

/* ---------------------------------------------------------- Technical ---- */

function TechnicalTab({ result }) {
  const scores = result.scores || {};
  const model = result.model || {};

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-3">
        <Metric label="P_url" value={scores.url_score?.toFixed(4)} />
        <Metric label="P_behavior" value={scores.behavior_score?.toFixed(4)} />
        <Metric label="P_visual" value={scores.visual_score?.toFixed(4)} />
      </div>

      <div className="space-y-1 rounded-lg border border-white/[0.06] bg-black/25 px-3 py-2.5 font-mono text-[10px] text-slate-400">
        <div className="text-slate-600">
          P_final = Σ (effective_weight × layer_score)
        </div>
        {["url", "behavior", "visual"].map((key) => {
          const weight = result.effective_weights?.[key];
          const score = scores[`${key}_score`];
          if (weight == null) return null;
          return (
            <div key={key}>
              {weight.toFixed(4)} × {Number(score || 0).toFixed(4)} ({key})
            </div>
          );
        })}
        <div className="border-t border-white/10 pt-1 font-semibold text-cyan-200">
          = {Number(result.confidence || 0).toFixed(4)} → {result.verdict}
        </div>
      </div>

      <div className="space-y-1 rounded-lg border border-white/[0.05] bg-white/[0.02] px-3 py-2.5 text-[10px]">
        <Row label="Model version" value={model.model_version} />
        <Row label="Trained at" value={model.trained_at} />
        <Row label="Algorithm" value={model.algorithm} />
        <Row label="Features" value={model.n_features} />
        <Row label="Analyzed at" value={result.analyzed_at} />
        <Row
          label="Total latency"
          value={result.latency_ms != null ? `${result.latency_ms} ms` : "—"}
        />
        <Row label="Whitelisted" value={result.whitelisted ? "yes" : "no"} />
      </div>

      {model.metrics && Object.keys(model.metrics).length > 0 && (
        <div className="rounded-lg border border-white/[0.06] px-3 py-2.5">
          <h4 className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">
            Model training metrics
          </h4>
          <div className="mt-1.5 grid grid-cols-2 gap-x-4 gap-y-1 text-[10px] sm:grid-cols-3">
            {[
              "accuracy",
              "precision",
              "recall",
              "f1",
              "roc_auc",
              "false_positive_rate",
            ].map((key) =>
              model.metrics[key] != null ? (
                <div key={key} className="flex justify-between gap-2">
                  <span className="text-slate-500">
                    {key.replace(/_/g, " ")}
                  </span>
                  <span className="font-mono text-slate-300">
                    {model.metrics[key]}
                  </span>
                </div>
              ) : null
            )}
          </div>

          {/* An accuracy figure is meaningless without knowing what it was
              measured on. Surface the provenance rather than leaving the
              number to speak for itself. */}
          {model.dataset_provenance && (
            <div className="mt-2 flex items-center gap-1.5 border-t border-white/[0.06] pt-1.5 text-[10px]">
              <span
                className={cn(
                  "inline-block h-1.5 w-1.5 rounded-full",
                  model.trained_on_real_data
                    ? "bg-emerald-400"
                    : "bg-amber-400"
                )}
              />
              <span className="text-slate-500">Trained on</span>
              <span className="font-medium text-slate-300">
                {model.trained_on_real_data
                  ? "real data"
                  : `${model.dataset_provenance.mode || "unknown"} data`}
              </span>
              {model.dataset_provenance.rows && (
                <span className="text-slate-600">
                  · {model.dataset_provenance.rows.toLocaleString()} rows
                </span>
              )}
            </div>
          )}
        </div>
      )}

      <details className="text-[10px]">
        <summary className="cursor-pointer text-slate-500 transition-colors hover:text-slate-200">
          Raw API response
        </summary>
        <pre className="mt-2 max-h-72 overflow-auto scroll-thin rounded-lg border border-white/[0.06] bg-black/40 p-3 font-mono text-[9px] leading-relaxed text-slate-300">
          {JSON.stringify(result, null, 2)}
        </pre>
      </details>
    </div>
  );
}
