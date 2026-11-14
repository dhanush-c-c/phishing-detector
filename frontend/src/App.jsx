import { useCallback, useEffect, useMemo, useState } from "react";
import { motion } from "framer-motion";
import {
  ArrowUpRight,
  CheckCircle2,
  Eye,
  GitMerge,
  Globe2,
  Layers3,
  Link2,
  Loader2,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
  WifiOff,
} from "lucide-react";
import UrlForm from "./components/UrlForm";
import LoadingStages from "./components/LoadingStages";
import ResultCard from "./components/ResultCard";
import ScanReport from "./components/ScanReport";
import HistoryPanel from "./components/HistoryPanel";
import { GridBackground } from "./components/ui/grid-background";
import { Meteors } from "./components/ui/meteors";
import { Spotlight } from "./components/ui/spotlight";
import { TextGenerateEffect } from "./components/ui/text-generate-effect";
import { ShinyText } from "./components/ui/shiny-text";
import { CountUp } from "./components/ui/count-up";
import { SpotlightCard } from "./components/ui/spotlight-card";
import { analyzeUrl, describeError, getHealth } from "./api";
import { cn } from "./lib/utils";

const DEFAULT_OPTIONS = {
  skip_visual: false,
  skip_behavior: false,
  include_whois: false,
  include_features: true,
};

export default function App() {
  const [status, setStatus] = useState("idle"); // idle | loading | result | error
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [options, setOptions] = useState(DEFAULT_OPTIONS);
  const [health, setHealth] = useState(null);
  const [history, setHistory] = useState([]);
  const [showReport, setShowReport] = useState(false);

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
      setStatus("loading");
      setError("");
      setResult(null);
      setShowReport(false);

      try {
        const data = await analyzeUrl(target, options);
        setResult(data);
        setStatus("result");
        setHistory((prev) =>
          [
            {
              url: target,
              verdict: data.verdict,
              confidence: data.confidence,
              at: data.analyzed_at,
            },
            ...prev.filter((h) => h.url !== target),
          ].slice(0, 8)
        );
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
    setShowReport(false);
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

  if (status === "result" && result && showReport) {
    return (
      <ScanReport result={result} onBack={() => setShowReport(false)} />
    );
  }

  return (
    <div id="top" className="relative min-h-screen overflow-x-clip">
      <div className="pointer-events-none fixed inset-0 -z-10">
        <GridBackground />
        <Spotlight className="-top-52 left-1/3" fill="#22d3ee" />
      </div>

      <Header health={health} />

      <main className="relative z-10 mx-auto w-full max-w-6xl px-4 pb-20 pt-10 sm:px-6 lg:px-8">
        <Hero />

        {modelWarning && <WarningBanner message={modelWarning} />}

        <section
          id="analyzer"
          className="relative mx-auto mt-8 max-w-4xl scroll-mt-24"
        >
          <UrlForm
            onAnalyze={handleAnalyze}
            loading={status === "loading"}
            options={options}
            onOptionsChange={setOptions}
          />
        </section>

        <div className="mx-auto mt-6 max-w-4xl space-y-5">
          {status === "loading" && <LoadingStages options={options} />}

          {status === "error" && (
            <motion.div
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              className="glass border-red-400/20 bg-red-500/[0.06] p-5"
            >
              <div className="flex items-center gap-2 text-sm font-semibold text-red-300">
                <TriangleAlert className="h-4 w-4" />
                Analysis failed
              </div>
              <p className="mt-2 break-words text-xs leading-relaxed text-red-200/80">
                {error}
              </p>
              <button onClick={reset} className="btn-ghost mt-3">
                Try again
              </button>
            </motion.div>
          )}

          {status === "result" && result && (
            <ResultCard
              result={result}
              onReset={reset}
              onViewReport={() => setShowReport(true)}
            />
          )}

          {status === "idle" && history.length > 0 && (
            <HistoryPanel history={history} onSelect={handleAnalyze} onClear={() => setHistory([])} />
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
  return (
    <header className="sticky top-0 z-50 border-b border-white/[0.06] bg-ink-950/70 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-6xl items-center gap-3 px-4 sm:px-6 lg:px-8">
        <a href="#top" className="group flex items-center gap-2.5">
          <span className="relative flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-400/25 bg-cyan-400/10 shadow-glow-cyan transition-colors group-hover:border-cyan-300/50">
            <ShieldCheck className="h-5 w-5 text-cyan-300" strokeWidth={1.8} />
          </span>
          <span className="font-display text-sm font-semibold tracking-tight text-white">
            Phishing Detector
          </span>
          <span className="hidden rounded border border-white/10 px-1.5 py-0.5 text-[10px] text-slate-500 sm:inline">
            v1.0
          </span>
        </a>

        <nav className="ml-5 hidden items-center gap-1 md:flex">
          <a
            href="#analyzer"
            className="rounded-lg px-3 py-1.5 text-xs font-medium text-slate-400 transition-colors hover:bg-white/5 hover:text-white"
          >
            Analyzer
          </a>
          <a
            href="#how-it-works"
            className="rounded-lg px-3 py-1.5 text-xs font-medium text-slate-400 transition-colors hover:bg-white/5 hover:text-white"
          >
            How it works
          </a>
        </nav>

        <div className="ml-auto flex items-center gap-2">
          <HealthPill health={health} />
          <a
            href="#analyzer"
            className="hidden items-center gap-1.5 rounded-lg border border-white/10 bg-white/[0.03] px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-cyan-400/30 hover:text-white sm:inline-flex"
          >
            Scan a URL
            <ArrowUpRight className="h-3.5 w-3.5" />
          </a>
        </div>
      </div>
    </header>
  );
}

function HealthPill({ health }) {
  const state = !health
    ? {
        Icon: Loader2,
        text: "Checking",
        cls: "border-slate-400/20 bg-slate-500/10 text-slate-400",
        spin: true,
        title: "Checking backend health",
      }
    : health.status === "unreachable"
    ? {
        Icon: WifiOff,
        text: "API offline",
        cls: "border-red-400/25 bg-red-500/10 text-red-300",
        title: "Start the backend on port 8000",
      }
    : health.model_ready
    ? {
        Icon: CheckCircle2,
        text: "System ready",
        cls: "border-emerald-400/25 bg-emerald-500/10 text-emerald-300",
        title: "Backend and model are ready",
      }
    : {
        Icon: TriangleAlert,
        text: "Model untrained",
        cls: "border-amber-400/25 bg-amber-500/10 text-amber-300",
        title: "Train the model before analysing URLs",
      };

  const Icon = state.Icon;

  return (
    <span
      title={state.title}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-medium",
        state.cls
      )}
    >
      <Icon
        className={cn("h-3 w-3", state.spin && "animate-spin")}
        strokeWidth={2}
      />
      {state.text}
    </span>
  );
}

function Hero() {
  const stats = [
    { icon: Layers3, value: 3, label: "analysis layers" },
    { icon: Link2, value: 48, label: "URL features" },
    { icon: ShieldCheck, value: 1, label: "fused verdict" },
  ];

  return (
    <section className="relative pt-4 sm:pt-8">
      <Meteors number={9} className="opacity-30" />

      <div className="relative mx-auto max-w-4xl text-center">
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45 }}
          className="inline-flex items-center gap-2 rounded-full border border-cyan-400/20 bg-cyan-400/[0.06] px-3 py-1.5 text-[10px] font-semibold uppercase tracking-[0.22em] text-cyan-200/90"
        >
          <span className="relative flex h-1.5 w-1.5">
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-cyan-300 opacity-60" />
            <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-cyan-300" />
          </span>
          <ShinyText speed={6}>Multi-layer phishing defense</ShinyText>
          <Sparkles className="h-3 w-3" />
        </motion.div>

        <motion.h1
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, delay: 0.08 }}
          className="mt-6 font-display text-4xl font-semibold leading-[1.05] tracking-[-0.035em] text-white sm:text-6xl lg:text-7xl"
        >
          See through the{" "}
          <span className="bg-gradient-to-r from-cyan-300 via-sky-400 to-violet-400 bg-clip-text text-transparent">
            disguise.
          </span>
        </motion.h1>

        <TextGenerateEffect
          words="Three independent signals. One calibrated verdict. URL structure, live page behavior, and visual fingerprints — fused in seconds."
          className="mx-auto mt-5 max-w-2xl text-sm leading-7 text-slate-400 sm:text-base"
        />

        <div className="mx-auto mt-8 grid max-w-2xl grid-cols-3 overflow-hidden rounded-2xl border border-white/[0.07] bg-white/[0.02] backdrop-blur-sm">
          {stats.map((stat, index) => (
            <div
              key={stat.label}
              className={cn(
                "flex flex-col items-center gap-1 px-2 py-3.5",
                index > 0 && "border-l border-white/[0.06]"
              )}
            >
              <stat.icon className="h-3.5 w-3.5 text-cyan-400/70" />
              <CountUp
                to={stat.value}
                duration={1.2}
                className="font-display text-lg font-semibold text-white"
              />
              <span className="text-[9px] uppercase tracking-[0.16em] text-slate-500 sm:text-[10px]">
                {stat.label}
              </span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

function WarningBanner({ message }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      className="mx-auto mt-8 flex max-w-4xl items-start gap-2.5 rounded-2xl border border-amber-400/20 bg-amber-500/[0.07] px-4 py-3 text-xs leading-relaxed text-amber-200/90"
    >
      <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
      <p>{message}</p>
    </motion.div>
  );
}

function HowItWorks() {
  const layers = [
    {
      icon: Link2,
      title: "URL Intelligence",
      weight: "40%",
      tone: "text-cyan-300",
      dot: "bg-cyan-300",
      iconBg: "border-cyan-400/20 bg-cyan-400/10",
      body:
        "48 structural features — length, entropy, special characters, TLD reputation, brand keywords — scored by a Random Forest classifier. Runs in under 500 ms with no page load.",
      signals: ["Lexical structure", "Brand keywords", "TLD reputation"],
    },
    {
      icon: Globe2,
      title: "Page Behavior",
      weight: "40%",
      tone: "text-violet-300",
      dot: "bg-violet-300",
      iconBg: "border-violet-400/20 bg-violet-400/10",
      body:
        "A sandboxed headless Chrome loads the page and inspects 12 signals: external form actions, hidden iframes, credential forms, redirect chains, suspicious JS, and more.",
      signals: ["Form actions", "Iframes & scripts", "Redirect chains"],
    },
    {
      icon: Eye,
      title: "Visual Similarity",
      weight: "20%",
      tone: "text-fuchsia-300",
      dot: "bg-fuchsia-300",
      iconBg: "border-fuchsia-400/20 bg-fuchsia-400/10",
      body:
        "The rendered page is screenshotted and compared pixel-by-pixel against reference screenshots of the most-impersonated brands using ORB keypoint matching and SSIM.",
      signals: ["ORB keypoints", "SSIM composition", "Brand references"],
    },
  ];

  return (
    <section id="how-it-works" className="mt-16 scroll-mt-24">
      <div className="mx-auto max-w-4xl text-center">
        <p className="text-[10px] font-semibold uppercase tracking-[0.24em] text-cyan-300/70">
          Inside the pipeline
        </p>
        <h2 className="mt-2 font-display text-2xl font-semibold tracking-tight text-white sm:text-3xl">
          Three layers. One answer.
        </h2>
        <p className="mx-auto mt-2 max-w-xl text-sm leading-6 text-slate-500">
          Each layer sees a different part of the attack. The fusion engine
          renormalises the weights when a layer is unavailable, so the verdict
          stays honest.
        </p>
      </div>

      <div className="mt-6 grid gap-3 md:grid-cols-2 lg:grid-cols-4">
        {layers.map((layer, index) => (
          <motion.div
            key={layer.title}
            initial={{ opacity: 0, y: 14 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, amount: 0.2 }}
            transition={{ duration: 0.4, delay: index * 0.06 }}
          >
            <SpotlightCard className="h-full p-5">
              <div className="flex items-center gap-2.5">
                <span
                  className={cn(
                    "flex h-9 w-9 items-center justify-center rounded-xl border",
                    layer.iconBg
                  )}
                >
                  <layer.icon className={cn("h-4 w-4", layer.tone)} />
                </span>
                <span className="ml-auto rounded-full border border-white/10 bg-white/[0.03] px-2 py-0.5 text-[10px] font-medium tabular-nums text-slate-400">
                  {layer.weight}
                </span>
              </div>
              <h3 className="mt-4 font-display text-sm font-semibold text-white">
                {layer.title}
              </h3>
              <p className="mt-2 text-[11px] leading-5 text-slate-500">
                {layer.body}
              </p>
              <ul className="mt-3 space-y-1.5 border-t border-white/[0.06] pt-3">
                {layer.signals.map((signal) => (
                  <li
                    key={signal}
                    className="flex items-center gap-1.5 text-[10px] text-slate-400"
                  >
                    <span className={cn("h-1 w-1 rounded-full", layer.dot)} />
                    {signal}
                  </li>
                ))}
              </ul>
            </SpotlightCard>
          </motion.div>
        ))}

        <motion.div
          initial={{ opacity: 0, y: 14 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, amount: 0.2 }}
          transition={{ duration: 0.4, delay: 0.18 }}
        >
          <SpotlightCard className="h-full border-cyan-400/15 bg-cyan-400/[0.035] p-5">
            <div className="flex items-center gap-2.5">
              <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-400/20 bg-emerald-400/10">
                <GitMerge className="h-4 w-4 text-emerald-300" />
              </span>
              <span className="ml-auto rounded-full border border-cyan-400/20 bg-cyan-400/10 px-2 py-0.5 text-[10px] font-medium text-cyan-300">
                fusion
              </span>
            </div>
            <h3 className="mt-4 font-display text-sm font-semibold text-white">
              Calibrated verdict
            </h3>
            <p className="mt-2 text-[11px] leading-5 text-slate-500">
              Layer scores are combined with calibrated weights, then mapped to
              a verdict against the frozen threshold. Missing layers are
              explicitly surfaced, never silently patched.
            </p>
            <div className="mt-3 border-t border-white/[0.06] pt-3">
              <div className="flex items-center justify-between text-[10px] text-slate-400">
                <span>URL</span>
                <span className="font-mono text-cyan-300">0.40</span>
              </div>
              <div className="mt-1 flex items-center justify-between text-[10px] text-slate-400">
                <span>Behavior</span>
                <span className="font-mono text-violet-300">0.40</span>
              </div>
              <div className="mt-1 flex items-center justify-between text-[10px] text-slate-400">
                <span>Visual</span>
                <span className="font-mono text-fuchsia-300">0.20</span>
              </div>
              <p className="mt-2 text-[9px] uppercase tracking-[0.14em] text-slate-600">
                threshold 0.7143
              </p>
            </div>
          </SpotlightCard>
        </motion.div>
      </div>
    </section>
  );
}

function Footer({ health }) {
  return (
    <footer className="relative z-10 border-t border-white/[0.06] bg-ink-950/60">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-5 text-[11px] text-slate-500 sm:px-6 lg:px-8">
        <span className="flex items-center gap-1.5 text-slate-400">
          <ShieldCheck className="h-3.5 w-3.5 text-cyan-400/70" />
          Phishing Detector
        </span>
        <span>Fusion: 0.40 URL + 0.40 Behavior + 0.20 Visual</span>
        {health?.visual_reference_db != null && (
          <span>
            Visual DB:{" "}
            {health.visual_reference_db ? "ready" : "not built"}
          </span>
        )}
        {health?.whitelist_entries != null && (
          <span>Whitelist: {health.whitelist_entries} domains</span>
        )}
        <span className="ml-auto hidden sm:inline">
          Built with React Bits + Aceternity UI
        </span>
        <span className="w-full text-slate-600 sm:ml-auto sm:w-auto">
          SJB Institute of Technology · IS&amp;E
        </span>
      </div>
    </footer>
  );
}
