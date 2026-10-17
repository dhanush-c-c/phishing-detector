import { useState } from "react";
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

const TABS = [
  { key: "url", label: "URL Intelligence", icon: "🔗" },
  { key: "behavior", label: "Page Behavior", icon: "🌐" },
  { key: "visual", label: "Visual Similarity", icon: "👁️" },
  { key: "technical", label: "Technical Details", icon: "📋" },
];

export default function BreakdownPanel({ result }) {
  const [tab, setTab] = useState("url");

  return (
    <div className="border-t border-slate-100">
      <div className="flex overflow-x-auto scroll-thin border-b border-slate-100">
        {TABS.map((t) => (
          <button
            key={t.key}
            onClick={() => setTab(t.key)}
            className={`shrink-0 px-4 py-2.5 text-xs font-medium border-b-2
              transition-colors whitespace-nowrap ${
                tab === t.key
                  ? "border-brand-600 text-brand-700 bg-brand-50/50"
                  : "border-transparent text-slate-500 hover:text-slate-800"
              }`}
          >
            <span className="mr-1.5">{t.icon}</span>
            {t.label}
          </button>
        ))}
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
      <p className="text-sm text-slate-500">
        No URL features returned. Enable “Return all 48 features” to see the
        full feature dump.
      </p>
    );
  }

  const chartData = signals.map((s) => {
    // Keep axis labels readable - long feature names get clipped otherwise.
    const raw = s.feature.replace(/_/g, " ");
    return {
      name: raw.length > 22 ? raw.slice(0, 21) + "…" : raw,
      value: s.contribution ?? s.importance ?? 0,
    };
  });

  return (
    <div className="space-y-5">
      <div>
        <h4 className="text-xs font-semibold text-slate-700 mb-2">
          Top contributing signals
        </h4>
        {chartData.length > 0 && (
          <div className="h-44 -ml-2">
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
                  tick={{ fontSize: 10, fill: "#475569" }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  formatter={(v) => [Number(v).toFixed(4), "contribution"]}
                  contentStyle={{ fontSize: 11, borderRadius: 8 }}
                />
                <Bar dataKey="value" radius={[0, 4, 4, 0]} barSize={12}>
                  {chartData.map((_, i) => (
                    <Cell key={i} fill={i === 0 ? "#C62828" : "#E64A19"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}

        <div className="mt-3 space-y-1.5">
          {signals.map((s) => (
            <div
              key={s.feature}
              className="flex items-center justify-between gap-3 text-xs
                         bg-slate-50 rounded-lg px-3 py-2"
            >
              <code className="font-mono text-slate-700">{s.feature}</code>
              <span className="text-slate-500 tabular-nums">
                = {String(s.value)}
                <span className="text-slate-300 mx-1.5">|</span>
                imp {Number(s.importance).toFixed(4)}
              </span>
            </div>
          ))}
        </div>
      </div>

      {entries.length > 0 && (
        <div>
          <h4 className="text-xs font-semibold text-slate-700 mb-2">
            All {entries.length} extracted features
          </h4>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5
                          max-h-64 overflow-y-auto scroll-thin pr-1">
            {entries.map(([key, value]) => (
              <div
                key={key}
                className={`rounded-lg px-2.5 py-1.5 text-[11px] border ${
                  value
                    ? "bg-orange-50 border-orange-200"
                    : "bg-slate-50 border-slate-200"
                }`}
              >
                <div className="text-slate-500 truncate" title={key}>
                  {key}
                </div>
                <div
                  className={`font-mono font-medium ${
                    value ? "text-orange-800" : "text-slate-400"
                  }`}
                >
                  {typeof value === "number" ? Number(value.toFixed(4)) : String(value)}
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
  const triggered = signals.filter((s) => s.triggered);

  return (
    <div className="space-y-5">
      <div className="flex items-center gap-2 text-xs text-slate-500">
        <span className="font-semibold text-slate-800">
          {triggered.length}
        </span>
        of {signals.length} signals triggered
        {raw.latency_ms != null && (
          <span className="ml-auto tabular-nums">
            {(raw.latency_ms / 1000).toFixed(2)}s
          </span>
        )}
      </div>

      <div className="space-y-2">
        {signals.map((s) => {
          const sev = severityStyle(s.severity);
          return (
            <div
              key={s.signal}
              className={`rounded-lg border px-3 py-2.5 ${
                s.triggered
                  ? "bg-orange-50 border-orange-200"
                  : "bg-white border-slate-200"
              }`}
            >
              <div className="flex items-center gap-2 flex-wrap">
                <span className={s.triggered ? "text-orange-700" : "text-slate-300"}>
                  {s.triggered ? "●" : "○"}
                </span>
                <span
                  className={`text-xs font-medium ${
                    s.triggered ? "text-slate-900" : "text-slate-500"
                  }`}
                >
                  {s.label}
                </span>
                <span className={`chip ${sev.cls}`}>{sev.label}</span>
                <span className="ml-auto text-[10px] text-slate-400 tabular-nums">
                  w {s.weight.toFixed(2)}
                </span>
              </div>
              <p className="mt-0.5 ml-5 text-[11px] text-slate-500">
                {s.detail}
              </p>
            </div>
          );
        })}
      </div>

      <div className="rounded-lg bg-slate-50 px-3 py-2.5 text-[11px] text-slate-500
                      space-y-0.5">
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
      <span>{label}</span>
      <span className={`text-slate-700 text-right break-all ${mono ? "font-mono" : ""}`}>
        {value ?? "—"}
      </span>
    </div>
  );
}

/* ------------------------------------------------------------- Visual ---- */

function VisualTab({ result }) {
  const vm = result.visual_match || {};
  const matches = vm.matches || [];
  const v = verdictStyle(result.verdict);

  if (vm.status && vm.status !== "ok") {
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
      <div className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3">
        <p className="text-xs font-medium text-slate-700 mb-1">
          Visual layer not available
        </p>
        <p className="text-[11px] text-slate-500">
          {messages[vm.status] || `Status: ${vm.status}`}
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3">
        <Metric label="Combined score" value={pct(vm.visual_score)} accent />
        <Metric
          label="Matched brand"
          value={vm.matched_brand || "no match"}
        />
        <Metric label="ORB ratio" value={pct(vm.orb_ratio)} />
        <Metric label="SSIM" value={pct(vm.ssim)} />
      </div>

      <div className="text-[11px] text-slate-500">
        Compared against {vm.reference_count ?? 0} reference screenshots
        {vm.target_keypoints != null && (
          <> · {vm.target_keypoints} ORB keypoints detected on target</>
        )}
      </div>

      {matches.length > 0 && (
        <div>
          <h4 className="text-xs font-semibold text-slate-700 mb-2">
            Closest reference matches
          </h4>
          <div className="space-y-2">
            {matches.map((m, i) => (
              <div key={m.brand} className="flex items-center gap-3">
                <span className="w-24 shrink-0 text-xs text-slate-600 truncate capitalize">
                  {m.brand}
                </span>
                <div className="flex-1 h-2 rounded-full bg-slate-200 overflow-hidden">
                  <div
                    className={`h-2 rounded-full ${i === 0 ? v.bar : "bg-slate-400"}`}
                    style={{ width: `${Math.min(m.combined * 100, 100)}%` }}
                  />
                </div>
                <span className="w-12 text-right text-[11px] tabular-nums text-slate-600">
                  {pct(m.combined)}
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
    <div className={`rounded-lg border px-3 py-2 ${
      accent ? "bg-brand-50 border-brand-200" : "bg-slate-50 border-slate-200"
    }`}>
      <div className="text-[10px] text-slate-500">{label}</div>
      <div className={`text-sm font-semibold capitalize ${
        accent ? "text-brand-700" : "text-slate-800"
      }`}>
        {value}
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

      <div className="rounded-lg bg-slate-50 px-3 py-2.5 text-[11px] text-slate-600
                      space-y-1 font-mono">
        <div className="text-slate-400">
          P_final = Σ (effective_weight × layer_score)
        </div>
        {["url", "behavior", "visual"].map((k) => {
          const w = result.effective_weights?.[k];
          const s = scores[`${k}_score`];
          if (w == null) return null;
          return (
            <div key={k}>
              {w.toFixed(4)} × {Number(s || 0).toFixed(4)} ({k})
            </div>
          );
        })}
        <div className="text-slate-900 font-semibold pt-1 border-t border-slate-200">
          = {Number(result.confidence || 0).toFixed(4)} → {result.verdict}
        </div>
      </div>

      <div className="rounded-lg bg-slate-50 px-3 py-2.5 text-[11px] text-slate-600
                      space-y-1">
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
        <div className="rounded-lg border border-slate-200 px-3 py-2.5">
          <h4 className="text-xs font-semibold text-slate-700 mb-1.5">
            Model training metrics
          </h4>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-1 text-[11px]">
            {["accuracy", "precision", "recall", "f1", "roc_auc",
              "false_positive_rate"].map((k) =>
              model.metrics[k] != null ? (
                <div key={k} className="flex justify-between">
                  <span className="text-slate-500">{k.replace(/_/g, " ")}</span>
                  <span className="font-mono text-slate-800">
                    {model.metrics[k]}
                  </span>
                </div>
              ) : null
            )}
          </div>

          {/* An accuracy figure is meaningless without knowing what it was
              measured on. Surface the provenance rather than leaving the
              number to speak for itself. */}
          {model.dataset_provenance && (
            <div className="mt-2 border-t border-slate-100 pt-1.5
                            flex items-center gap-1.5 text-[10px]">
              <span
                className={`inline-block h-1.5 w-1.5 rounded-full ${
                  model.trained_on_real_data ? "bg-emerald-500" : "bg-amber-500"
                }`}
              />
              <span className="text-slate-500">Trained on</span>
              <span className="font-medium text-slate-700">
                {model.trained_on_real_data
                  ? "real data"
                  : `${model.dataset_provenance.mode || "unknown"} data`}
              </span>
              {model.dataset_provenance.rows && (
                <span className="text-slate-400">
                  · {model.dataset_provenance.rows.toLocaleString()} rows
                </span>
              )}
            </div>
          )}
        </div>
      )}

      <details className="text-[11px]">
        <summary className="cursor-pointer text-slate-500 hover:text-slate-800">
          Raw API response
        </summary>
        <pre className="mt-2 max-h-72 overflow-auto scroll-thin rounded-lg
                        bg-slate-900 text-slate-100 p-3 font-mono text-[10px]
                        leading-relaxed">
          {JSON.stringify(result, null, 2)}
        </pre>
      </details>
    </div>
  );
}
