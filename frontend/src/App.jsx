import { useCallback, useEffect, useMemo, useState } from "react";
import UrlForm from "./components/UrlForm";
import LoadingStages from "./components/LoadingStages";
import ResultCard from "./components/ResultCard";
import HistoryPanel from "./components/HistoryPanel";
import { analyzeUrl, describeError, getHealth } from "./api";

const DEFAULT_OPTIONS = {
  skip_visual: false,
  skip_behavior: false,
  include_whois: false,
  include_features: true,
};

export default function App() {
  const [url, setUrl] = useState("");
  const [status, setStatus] = useState("idle"); // idle | loading | result | error
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [options, setOptions] = useState(DEFAULT_OPTIONS);
  const [health, setHealth] = useState(null);
  const [history, setHistory] = useState([]);

  // ---- backend health, checked once on mount ---------------------------
  useEffect(() => {
    let cancelled = false;
    getHealth()
      .then((h) => !cancelled && setHealth(h))
      .catch(() => !cancelled && setHealth({ status: "unreachable" }));
    return () => {
      cancelled = true;
    };
  }, []);

  const handleAnalyze = useCallback(
    async (target) => {
      setUrl(target);
      setStatus("loading");
      setError("");
      setResult(null);

      try {
        const data = await analyzeUrl(target, options);
        setResult(data);
        setStatus("result");
        setHistory((prev) => [
          {
            url: target,
            verdict: data.verdict,
            confidence: data.confidence,
            at: data.analyzed_at,
          },
          ...prev.filter((h) => h.url !== target),
        ].slice(0, 8));
      } catch (err) {
        setError(describeError(err));
        setStatus("error");
      }
    },
    [options]
  );

  const reset = () => {
    setStatus("idle");
    setResult(null);
    setError("");
  };

  const modelWarning = useMemo(() => {
    if (!health) return null;
    if (health.status === "unreachable") {
      return "Backend unreachable — start it with `python -m uvicorn backend.app:app --port 8000`.";
    }
    if (health.model_ready === false) {
      return "The ML model is not trained yet. Run `python -m ml.build_dataset` then `python -m ml.train`.";
    }
    return null;
  }, [health]);

  return (
    <div className="min-h-screen flex flex-col">
      <Header health={health} />

      <main className="flex-1 w-full max-w-3xl mx-auto px-4 py-8 sm:py-10">
        <div className="text-center mb-7">
          <h1 className="text-2xl sm:text-3xl font-bold text-slate-900 tracking-tight">
            🛡️ Phishing Website Detector
          </h1>
          <p className="mt-2 text-sm text-slate-500">
            Multi-layer analysis — ML URL classification, live page behavior,
            and visual fingerprint matching
          </p>
        </div>

        {modelWarning && (
          <div className="mb-4 rounded-xl border border-amber-200 bg-amber-50
                          px-4 py-3 text-xs text-amber-900">
            {modelWarning}
          </div>
        )}

        <UrlForm
          onAnalyze={handleAnalyze}
          loading={status === "loading"}
          options={options}
          onOptionsChange={setOptions}
        />

        <div className="mt-5 space-y-4">
          {status === "loading" && <LoadingStages options={options} />}

          {status === "error" && (
            <div className="card p-5 border-red-200 bg-red-50 animate-fade-up">
              <p className="text-sm font-semibold text-red-800 mb-1">
                Analysis failed
              </p>
              <p className="text-xs text-red-700 break-words">{error}</p>
              <button onClick={reset} className="btn-ghost mt-3">
                Try again
              </button>
            </div>
          )}

          {status === "result" && result && (
            <ResultCard result={result} onReset={reset} />
          )}

          {status === "idle" && history.length > 0 && (
            <HistoryPanel history={history} onSelect={handleAnalyze} />
          )}
        </div>

        {status === "idle" && <HowItWorks />}
      </main>

      <Footer health={health} />
    </div>
  );
}

/* ------------------------------------------------------------------ */

function Header({ health }) {
  const state = !health
    ? { cls: "bg-slate-100 text-slate-500", text: "checking…" }
    : health.status === "unreachable"
    ? { cls: "bg-red-100 text-red-700", text: "API offline" }
    : health.model_ready
    ? { cls: "bg-emerald-100 text-emerald-800", text: "API ready" }
    : { cls: "bg-amber-100 text-amber-800", text: "model untrained" };

  return (
    <header className="border-b border-slate-200 bg-white/80 backdrop-blur
                       sticky top-0 z-10">
      <div className="max-w-3xl mx-auto px-4 h-14 flex items-center gap-3">
        <span className="font-semibold text-slate-800 text-sm">
          Phishing Detector
        </span>
        <span className="text-[10px] text-slate-400 border border-slate-200
                         rounded px-1.5 py-0.5">
          v1.0
        </span>
        <span className={`ml-auto chip border-0 ${state.cls}`}>
          <span className="w-1.5 h-1.5 rounded-full bg-current" />
          {state.text}
        </span>
      </div>
    </header>
  );
}

function HowItWorks() {
  const layers = [
    {
      icon: "🔗",
      title: "URL Intelligence",
      weight: "40%",
      body: "48 structural features — length, entropy, special characters, TLD reputation, brand keywords — scored by a Random Forest classifier. Runs in under 500 ms with no page load.",
    },
    {
      icon: "🌐",
      title: "Page Behavior",
      weight: "40%",
      body: "A sandboxed headless Chrome loads the page and inspects 12 signals: external form actions, hidden iframes, credential forms, redirect chains, suspicious JS, and more.",
    },
    {
      icon: "👁️",
      title: "Visual Similarity",
      weight: "20%",
      body: "The rendered page is screenshotted and compared pixel-by-pixel against reference screenshots of the most-impersonated brands using ORB keypoint matching and SSIM.",
    },
  ];

  return (
    <section className="mt-10">
      <h2 className="text-xs font-semibold text-slate-500 uppercase
                     tracking-wider mb-3 text-center">
        How the analysis works
      </h2>
      <div className="grid sm:grid-cols-3 gap-3">
        {layers.map((l) => (
          <div key={l.title} className="card p-4">
            <div className="flex items-center gap-2 mb-1.5">
              <span className="text-lg">{l.icon}</span>
              <span className="text-xs font-semibold text-slate-800">
                {l.title}
              </span>
              <span className="ml-auto text-[10px] text-brand-600 font-medium">
                {l.weight}
              </span>
            </div>
            <p className="text-[11px] leading-relaxed text-slate-500">
              {l.body}
            </p>
          </div>
        ))}
      </div>
    </section>
  );
}

function Footer({ health }) {
  return (
    <footer className="border-t border-slate-200 mt-10">
      <div className="max-w-3xl mx-auto px-4 py-5 flex flex-wrap items-center
                      gap-x-4 gap-y-1 text-[11px] text-slate-400">
        <span>
          Fusion: 0.40 × URL + 0.40 × Behavior + 0.20 × Visual
        </span>
        {health?.visual_reference_db != null && (
          <span>
            Visual reference DB:{" "}
            {health.visual_reference_db ? "ready" : "not built"}
          </span>
        )}
        {health?.whitelist_entries != null && (
          <span>Whitelist: {health.whitelist_entries} domains</span>
        )}
        <span className="ml-auto">
          SJB Institute of Technology · IS&amp;E
        </span>
      </div>
    </footer>
  );
}
