import { useEffect, useState } from "react";
import { motion } from "framer-motion";
import {
  Check,
  Eye,
  Globe2,
  Link2,
  ScanSearch,
} from "lucide-react";
import { cn } from "../lib/utils";

const STAGES = [
  {
    key: "url",
    label: "Analyzing URL structure",
    icon: Link2,
    ms: 900,
  },
  {
    key: "behavior",
    label: "Scanning page behavior",
    icon: Globe2,
    ms: 3500,
  },
  {
    key: "visual",
    label: "Comparing visual fingerprint",
    icon: Eye,
    ms: 3500,
  },
];

export default function LoadingStages({ options = {} }) {
  const stages = STAGES.filter((stage) => {
    if (stage.key === "visual" && options.skip_visual) return false;
    if (stage.key === "behavior" && options.skip_behavior) return false;
    return true;
  });

  const [active, setActive] = useState(0);
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    let index = 0;
    const timers = [];
    for (let i = 1; i < stages.length; i += 1) {
      index += stages[i - 1].ms;
      timers.push(setTimeout(() => setActive(i), index));
    }
    return () => timers.forEach(clearTimeout);
  }, [stages.length]);

  useEffect(() => {
    const timer = setInterval(() => setElapsed((value) => value + 1), 1000);
    return () => clearInterval(timer);
  }, []);

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      className="glass relative overflow-hidden p-5 sm:p-6"
    >
      <div className="pointer-events-none absolute -right-16 -top-20 h-48 w-48 rounded-full bg-cyan-400/[0.08] blur-3xl" />

      <div className="relative flex items-center gap-4">
        <div className="relative flex h-20 w-20 shrink-0 items-center justify-center">
          <div className="absolute inset-0 rounded-full border border-cyan-400/15" />
          <div className="absolute inset-3 rounded-full border border-cyan-400/10" />
          <div className="absolute inset-0 animate-[spin_2.4s_linear_infinite] rounded-full [background:conic-gradient(from_0deg,transparent_0deg,transparent_300deg,rgba(34,211,238,0.55)_360deg)]" />
          <div className="absolute inset-[18px] rounded-full bg-[#070b12]" />
          <ScanSearch className="relative h-6 w-6 text-cyan-300" />
        </div>

        <div>
          <div className="flex items-center gap-2">
            <span className="relative flex h-2 w-2">
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-cyan-400 opacity-60" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-cyan-400" />
            </span>
            <p className="font-display text-sm font-semibold text-white">
              Running multi-layer analysis
            </p>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            A headless browser is loading the page — typically 5–15s.
          </p>
        </div>

        <span className="ml-auto self-start rounded-full border border-white/10 bg-white/[0.03] px-2.5 py-1 font-mono text-[10px] tabular-nums text-slate-400">
          {elapsed}s
        </span>
      </div>

      <ol className="relative mt-6 space-y-4">
        {stages.map((stage, index) => {
          const state =
            index < active ? "done" : index === active ? "active" : "pending";
          const Icon = stage.icon;

          return (
            <li key={stage.key} className="flex items-start gap-3">
              <span
                className={cn(
                  "mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full border transition-colors",
                  state === "done" &&
                    "border-emerald-400/30 bg-emerald-400/10 text-emerald-300",
                  state === "active" &&
                    "border-cyan-400/30 bg-cyan-400/10 text-cyan-300",
                  state === "pending" &&
                    "border-white/10 bg-white/[0.02] text-slate-600"
                )}
              >
                {state === "done" ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Icon className="h-3.5 w-3.5" />
                )}
              </span>

              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-3">
                  <span
                    className={cn(
                      "text-xs transition-colors",
                      state === "active" && "font-medium text-white",
                      state === "done" && "text-slate-400",
                      state === "pending" && "text-slate-600"
                    )}
                  >
                    {stage.label}
                    {state === "active" && (
                      <motion.span
                        animate={{ opacity: [0.35, 1, 0.35] }}
                        transition={{ duration: 1.4, repeat: Infinity }}
                        className="ml-1 inline-block"
                      >
                        …
                      </motion.span>
                    )}
                  </span>
                  <span className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
                    {state === "done"
                      ? "done"
                      : state === "active"
                      ? "running"
                      : "queued"}
                  </span>
                </div>

                {state === "active" && (
                  <div className="mt-2 h-px overflow-hidden rounded-full bg-white/[0.06]">
                    <motion.div
                      initial={{ x: "-100%" }}
                      animate={{ x: "100%" }}
                      transition={{
                        duration: 1.8,
                        repeat: Infinity,
                        ease: "easeInOut",
                      }}
                      className="h-px w-1/2 bg-gradient-to-r from-transparent via-cyan-400 to-transparent"
                    />
                  </div>
                )}
              </div>
            </li>
          );
        })}
      </ol>
    </motion.div>
  );
}
