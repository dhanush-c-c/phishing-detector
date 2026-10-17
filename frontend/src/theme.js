// Verdict presentation, matching PRD section 9.2.

export const VERDICTS = {
  legitimate: {
    label: "Legitimate",
    icon: "✅",
    message: "Safe to visit",
    hex: "#2E7D32",
    bg: "bg-emerald-50",
    border: "border-emerald-200",
    badge: "bg-emerald-100 text-emerald-800 border-emerald-300",
    bar: "bg-emerald-600",
    text: "text-emerald-800",
  },
  suspicious: {
    label: "Suspicious",
    icon: "⚠️",
    message: "Proceed with caution",
    hex: "#F57F17",
    bg: "bg-amber-50",
    border: "border-amber-200",
    badge: "bg-amber-100 text-amber-900 border-amber-300",
    bar: "bg-amber-500",
    text: "text-amber-900",
  },
  likely_phishing: {
    label: "Likely Phishing",
    icon: "🚨",
    message: "High risk detected",
    hex: "#E64A19",
    bg: "bg-orange-50",
    border: "border-orange-200",
    badge: "bg-orange-100 text-orange-900 border-orange-300",
    bar: "bg-orange-600",
    text: "text-orange-900",
  },
  phishing: {
    label: "Phishing",
    icon: "❌",
    message: "Do not visit",
    hex: "#C62828",
    bg: "bg-red-50",
    border: "border-red-200",
    badge: "bg-red-100 text-red-800 border-red-300",
    bar: "bg-red-700",
    text: "text-red-800",
  },
  unavailable: {
    label: "Analysis unavailable",
    icon: "⬜",
    message: "No layer could analyse this URL",
    hex: "#64748B",
    bg: "bg-slate-100",
    border: "border-slate-300",
    badge: "bg-slate-200 text-slate-700 border-slate-400",
    bar: "bg-slate-500",
    text: "text-slate-700",
  },
};

export const FALLBACK_VERDICT = VERDICTS.suspicious;

export function verdictStyle(verdict) {
  return VERDICTS[verdict] || FALLBACK_VERDICT;
}

// Severity chips for behavioral signals
export const SEVERITY = {
  very_high: { label: "Very High", cls: "bg-red-100 text-red-800 border-red-300" },
  high: { label: "High", cls: "bg-orange-100 text-orange-800 border-orange-300" },
  medium: { label: "Medium", cls: "bg-amber-100 text-amber-800 border-amber-300" },
  low: { label: "Low", cls: "bg-slate-100 text-slate-600 border-slate-300" },
};

export function severityStyle(severity) {
  return SEVERITY[severity] || SEVERITY.medium;
}

export const LAYER_LABELS = {
  url: { title: "URL Intelligence", icon: "🔗", weight: 0.4 },
  behavior: { title: "Page Behavior", icon: "🌐", weight: 0.4 },
  visual: { title: "Visual Similarity", icon: "👁️", weight: 0.2 },
};

export function pct(value) {
  return `${Math.round((Number(value) || 0) * 100)}%`;
}
