// Verdict presentation, matching PRD section 9.2 and the dark console theme.

export const VERDICTS = {
  legitimate: {
    label: "Legitimate",
    icon: "✅",
    message: "Safe to visit",
    hex: "#34D399",
    bg: "bg-emerald-500/10",
    border: "border-emerald-400/25",
    badge: "bg-emerald-500/10 text-emerald-300 border-emerald-400/30",
    bar: "bg-emerald-400",
    text: "text-emerald-300",
  },
  suspicious: {
    label: "Suspicious",
    icon: "⚠️",
    message: "Proceed with caution",
    hex: "#FBBF24",
    bg: "bg-amber-500/10",
    border: "border-amber-400/25",
    badge: "bg-amber-500/10 text-amber-300 border-amber-400/30",
    bar: "bg-amber-400",
    text: "text-amber-300",
  },
  likely_phishing: {
    label: "Likely Phishing",
    icon: "🚨",
    message: "High risk detected",
    hex: "#FB923C",
    bg: "bg-orange-500/10",
    border: "border-orange-400/25",
    badge: "bg-orange-500/10 text-orange-300 border-orange-400/30",
    bar: "bg-orange-400",
    text: "text-orange-300",
  },
  phishing: {
    label: "Phishing",
    icon: "❌",
    message: "Do not visit",
    hex: "#F87171",
    bg: "bg-red-500/10",
    border: "border-red-400/25",
    badge: "bg-red-500/10 text-red-300 border-red-400/30",
    bar: "bg-red-400",
    text: "text-red-300",
  },
  unavailable: {
    label: "Analysis unavailable",
    icon: "⬜",
    message: "No layer could analyse this URL",
    hex: "#94A3B8",
    bg: "bg-slate-500/10",
    border: "border-slate-400/25",
    badge: "bg-slate-500/10 text-slate-300 border-slate-400/30",
    bar: "bg-slate-400",
    text: "text-slate-300",
  },
};

export const FALLBACK_VERDICT = VERDICTS.suspicious;

export function verdictStyle(verdict) {
  return VERDICTS[verdict] || FALLBACK_VERDICT;
}

// Severity chips for behavioral signals
export const SEVERITY = {
  very_high: {
    label: "Very High",
    cls: "bg-red-500/10 text-red-300 border-red-400/30",
  },
  high: {
    label: "High",
    cls: "bg-orange-500/10 text-orange-300 border-orange-400/30",
  },
  medium: {
    label: "Medium",
    cls: "bg-amber-500/10 text-amber-300 border-amber-400/30",
  },
  low: {
    label: "Low",
    cls: "bg-slate-500/10 text-slate-300 border-slate-400/30",
  },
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
