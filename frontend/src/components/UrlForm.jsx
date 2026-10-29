import { useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Ban,
  ChevronDown,
  ClipboardPaste,
  Copy,
  Fish,
  Link2,
  Loader2,
  ScanSearch,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { StarBorder } from "./ui/star-border";
import { MovingBorder } from "./ui/moving-border";
import { cn } from "../lib/utils";

const EXAMPLES = [
  {
    label: "Safe",
    url: "https://www.sbi.co.in/",
    icon: ShieldCheck,
    tone: "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-300 hover:bg-emerald-400/10",
    note: "Full three-layer analysis",
  },
  {
    label: "Phishing",
    url: "http://paypal-verify-secure.xyz/login",
    icon: Fish,
    tone: "border-red-400/20 bg-red-400/[0.06] text-red-300 hover:bg-red-400/10",
    note: "Demo host does not resolve — URL-only score",
  },
  {
    label: "Clone",
    url: "http://paypal.com.secure-login.tk/account",
    icon: Copy,
    tone: "border-orange-400/20 bg-orange-400/[0.06] text-orange-300 hover:bg-orange-400/10",
    note: "Demo host does not resolve — URL-only score (no visual match)",
  },
  {
    label: "Blocked IP",
    url: "http://203.0.113.45/paypal/login.php",
    icon: Ban,
    tone: "border-rose-400/20 bg-rose-400/[0.06] text-rose-300 hover:bg-rose-400/10",
    note: "Reserved address — refused as BLOCKED_ADDRESS (422)",
  },
];

const OPTIONS = [
  {
    key: "skip_visual",
    label: "Skip visual scan",
    hint: "Faster; skips screenshot capture",
  },
  {
    key: "skip_behavior",
    label: "Skip behavior scan",
    hint: "Skips the headless browser entirely",
  },
  {
    key: "include_whois",
    label: "Include WHOIS lookup",
    hint: "Adds domain age (slower)",
  },
  {
    key: "include_features",
    label: "Return all 48 features",
    hint: "Full feature dump in the response",
  },
];

export default function UrlForm({
  onAnalyze,
  loading,
  disabled,
  options,
  onOptionsChange,
}) {
  const [url, setUrl] = useState("");
  const [showOptions, setShowOptions] = useState(false);

  function submit(event) {
    event?.preventDefault();
    const trimmed = url.trim();
    if (!trimmed || loading || disabled) return;
    onAnalyze(trimmed);
  }

  async function pasteFromClipboard() {
    try {
      const text = await navigator.clipboard.readText();
      if (text.trim()) setUrl(text.trim());
    } catch {
      // Clipboard permission can be denied; the input remains editable.
    }
  }

  return (
    <StarBorder
      color="#22d3ee"
      speed="9s"
      className="border border-white/[0.08]"
      innerClassName="relative overflow-hidden bg-[#070b12]/95 p-5 sm:p-6"
    >
      <div className="pointer-events-none absolute -right-20 -top-24 h-56 w-56 rounded-full bg-cyan-400/[0.06] blur-3xl" />

      <div className="relative flex items-center gap-2.5">
        <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-400/20 bg-cyan-400/10">
          <ScanSearch className="h-4 w-4 text-cyan-300" />
        </span>
        <div>
          <h2 className="font-display text-sm font-semibold tracking-tight text-white">
            Threat analyzer
          </h2>
          <p className="text-[11px] text-slate-500">
            Paste a URL. We&apos;ll inspect it layer by layer.
          </p>
        </div>
        <span className="ml-auto inline-flex items-center gap-1.5 rounded-full border border-emerald-400/20 bg-emerald-400/[0.06] px-2.5 py-1 text-[10px] font-medium text-emerald-300">
          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
          Ready
        </span>
      </div>

      <form
        onSubmit={submit}
        className="relative mt-5 flex flex-col gap-2 sm:flex-row"
      >
        <div className="relative min-w-0 flex-1">
          <Link2 className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-600" />
          <input
            type="text"
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            placeholder="Paste a URL — e.g. https://example.com/login"
            spellCheck={false}
            autoComplete="off"
            inputMode="url"
            aria-label="URL to analyse"
            disabled={loading}
            className="h-12 w-full rounded-xl border border-white/10 bg-white/[0.03] pl-10 pr-20 text-sm text-white placeholder:text-slate-600 transition-colors focus:border-cyan-400/50 focus:bg-white/[0.04] focus:outline-none focus:ring-2 focus:ring-cyan-400/20 disabled:opacity-60"
          />
          <button
            type="button"
            onClick={pasteFromClipboard}
            disabled={loading}
            title="Paste from clipboard"
            className="absolute right-2 top-1/2 inline-flex -translate-y-1/2 items-center gap-1 rounded-lg px-2 py-1 text-[10px] font-medium text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-200 disabled:opacity-50"
          >
            <ClipboardPaste className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Paste</span>
          </button>
        </div>

        <MovingBorder
          as="button"
          type="submit"
          disabled={!url.trim() || loading || disabled}
          duration={3200}
          borderRadius="0.75rem"
          containerClassName={cn(
            "h-12 w-full shrink-0 sm:w-auto",
            (!url.trim() || loading || disabled) && "opacity-50 saturate-50"
          )}
          className="h-full w-full min-w-[8.5rem] rounded-xl bg-[#0b1220] px-5 text-sm font-semibold text-cyan-100 transition-colors hover:bg-[#111b2b] disabled:cursor-not-allowed"
        >
          {loading ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              Analyzing
            </>
          ) : (
            <>
              <ScanSearch className="h-4 w-4" />
              Analyze
            </>
          )}
        </MovingBorder>
      </form>

      <div className="relative mt-4 flex flex-wrap items-center gap-2">
        <span className="text-[10px] uppercase tracking-[0.16em] text-slate-600">
          Try
        </span>
        {EXAMPLES.map((example) => {
          const Icon = example.icon;
          return (
            <button
              key={example.url}
              type="button"
              disabled={loading}
              onClick={() => setUrl(example.url)}
              title={`${example.url} — ${example.note}`}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors disabled:opacity-40",
                example.tone
              )}
            >
              <Icon className="h-3 w-3" />
              {example.label}
            </button>
          );
        })}

        <button
          type="button"
          onClick={() => setShowOptions((value) => !value)}
          className="ml-auto inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-[11px] font-medium text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-200"
        >
          <SlidersHorizontal className="h-3.5 w-3.5" />
          Options
          <ChevronDown
            className={cn(
              "h-3 w-3 transition-transform",
              showOptions && "rotate-180"
            )}
          />
        </button>
      </div>

      <p className="relative mt-2 text-[10px] leading-4 text-slate-600">
        The Phishing and Clone demo hosts do not resolve, so those chips return
        URL-only scores (Clone cannot show a visual match). The Blocked IP chip
        is refused as a reserved address.
      </p>

      <AnimatePresence initial={false}>
        {showOptions && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.22, ease: "easeOut" }}
            className="relative overflow-hidden"
          >
            <div className="mt-4 grid gap-1 border-t border-white/[0.06] pt-3 sm:grid-cols-2">
              {OPTIONS.map((option) => (
                <Toggle
                  key={option.key}
                  label={option.label}
                  hint={option.hint}
                  checked={options[option.key]}
                  onChange={(value) =>
                    onOptionsChange({ ...options, [option.key]: value })
                  }
                />
              ))}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </StarBorder>
  );
}

function Toggle({ label, hint, checked, onChange }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className="group flex w-full items-start gap-3 rounded-xl px-2 py-2 text-left transition-colors hover:bg-white/[0.03]"
    >
      <span
        className={cn(
          "relative mt-0.5 flex h-5 w-9 shrink-0 items-center rounded-full border p-0.5 transition-colors",
          checked
            ? "border-cyan-400/40 bg-cyan-400/80"
            : "border-slate-600 bg-slate-800"
        )}
      >
        <motion.span
          animate={{ x: checked ? 16 : 0 }}
          transition={{ type: "spring", stiffness: 500, damping: 32 }}
          className="h-3.5 w-3.5 rounded-full bg-white shadow-sm"
        />
      </span>
      <span className="min-w-0">
        <span className="block text-xs font-medium text-slate-200">
          {label}
        </span>
        <span className="block text-[10px] leading-4 text-slate-500">
          {hint}
        </span>
      </span>
    </button>
  );
}
