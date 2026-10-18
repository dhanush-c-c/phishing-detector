import { useState } from "react";

const EXAMPLES = [
  {
    label: "Safe",
    url: "https://www.sbi.co.in/",
    tone: "text-emerald-700",
    note: "Full three-layer analysis",
  },
  {
    label: "Phishing",
    url: "http://paypal-verify-secure.xyz/login",
    tone: "text-red-700",
    note: "Demo host does not resolve - URL-only score",
  },
  {
    label: "Clone",
    url: "http://paypal.com.secure-login.tk/account",
    tone: "text-orange-700",
    note: "Demo host does not resolve - URL-only score (no visual match)",
  },
  {
    label: "Blocked IP",
    url: "http://203.0.113.45/paypal/login.php",
    tone: "text-red-700",
    note: "Reserved address - refused as BLOCKED_ADDRESS (422)",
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

  return (
    <div className="card p-5 sm:p-6">
      <form onSubmit={submit} className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <span className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400">
            🔍
          </span>
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Paste a URL — e.g. https://example.com/login"
            spellCheck={false}
            autoComplete="off"
            disabled={loading}
            className="w-full border border-slate-300 rounded-xl pl-10 pr-3 py-3 text-sm
                       focus:outline-none focus:ring-2 focus:ring-brand-500
                       focus:border-brand-500 disabled:bg-slate-50"
          />
        </div>
        <button
          type="submit"
          disabled={!url.trim() || loading || disabled}
          className="btn-primary shrink-0 flex items-center justify-center gap-2"
        >
          {loading ? (
            <>
              <span className="w-4 h-4 border-2 border-white/40 border-t-white rounded-full animate-spin" />
              Analyzing
            </>
          ) : (
            <>🛡️ Analyze</>
          )}
        </button>
      </form>

      <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-2">
        <span className="text-xs text-slate-400">Try:</span>
        {EXAMPLES.map((ex) => (
          <button
            key={ex.url}
            type="button"
            disabled={loading}
            onClick={() => setUrl(ex.url)}
            className={`text-xs font-medium hover:underline disabled:opacity-50 ${ex.tone}`}
            title={`${ex.url} - ${ex.note}`}
          >
            {ex.label}
          </button>
        ))}
        <button
          type="button"
          onClick={() => setShowOptions((v) => !v)}
          className="ml-auto text-xs text-slate-500 hover:text-brand-700"
        >
          {showOptions ? "▾ Hide options" : "▸ Analysis options"}
        </button>
      </div>

      <p className="mt-2 text-[11px] leading-relaxed text-slate-400">
        The Phishing and Clone demo hosts do not resolve, so those chips return
        URL-only scores (Clone cannot show a visual match). The Blocked IP chip
        is refused as a reserved address.
      </p>

      {showOptions && (
        <div className="mt-3 pt-3 border-t border-slate-100 grid sm:grid-cols-2 gap-2">
          <Toggle
            label="Skip visual scan"
            hint="Faster; skips screenshot capture"
            checked={options.skip_visual}
            onChange={(v) => onOptionsChange({ ...options, skip_visual: v })}
          />
          <Toggle
            label="Skip behavior scan"
            hint="Skips the headless browser entirely"
            checked={options.skip_behavior}
            onChange={(v) => onOptionsChange({ ...options, skip_behavior: v })}
          />
          <Toggle
            label="Include WHOIS lookup"
            hint="Adds domain age (slower)"
            checked={options.include_whois}
            onChange={(v) => onOptionsChange({ ...options, include_whois: v })}
          />
          <Toggle
            label="Return all 48 features"
            hint="Full feature dump in the response"
            checked={options.include_features}
            onChange={(v) => onOptionsChange({ ...options, include_features: v })}
          />
        </div>
      )}
    </div>
  );
}

function Toggle({ label, hint, checked, onChange }) {
  return (
    <label className="flex items-start gap-2.5 cursor-pointer select-none py-1">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-4 w-4 rounded border-slate-300 text-brand-600
                   focus:ring-brand-500"
      />
      <span>
        <span className="block text-xs font-medium text-slate-700">{label}</span>
        <span className="block text-[11px] text-slate-400">{hint}</span>
      </span>
    </label>
  );
}
