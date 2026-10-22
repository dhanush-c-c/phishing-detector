import { motion } from "framer-motion";
import { pct } from "../theme";
import { cn } from "../lib/utils";

export default function ScoreBar({
  label,
  score,
  weight,
  accent = "#22D3EE",
  note,
  icon: Icon,
  available = true,
}) {
  const value = Math.min(Math.max(Number(score) || 0, 0), 1);
  const missing = !available || score == null;

  return (
    <div className="group">
      <div className="flex items-start gap-3">
        {Icon && (
          <span
            className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border"
            style={{
              borderColor: `${accent}33`,
              backgroundColor: `${accent}12`,
            }}
          >
            <Icon className="h-3.5 w-3.5" style={{ color: accent }} />
          </span>
        )}

        <div className="min-w-0 flex-1">
          <div className="flex items-baseline justify-between gap-3">
            <span className="text-xs font-medium text-slate-200">{label}</span>
            <span
              className={cn(
                "text-xs font-semibold tabular-nums",
                missing ? "text-slate-600" : "text-white"
              )}
            >
              {missing ? "—" : pct(value)}
            </span>
          </div>

          <div className="mt-1.5 flex items-center gap-2.5">
            <div className="h-2 flex-1 overflow-hidden rounded-full bg-white/[0.06]">
              <motion.div
                initial={{ width: 0 }}
                animate={{ width: missing ? 0 : `${value * 100}%` }}
                transition={{ duration: 0.9, ease: [0.22, 1, 0.36, 1] }}
                className="h-full rounded-full"
                style={{
                  backgroundColor: accent,
                  boxShadow: missing ? "none" : `0 0 18px ${accent}66`,
                }}
              />
            </div>
            {weight != null && (
              <span className="w-14 shrink-0 whitespace-nowrap text-right text-[10px] tabular-nums text-slate-500">
                <span className="hidden sm:inline">weight </span>
                {Math.round(weight * 100)}%
              </span>
            )}
          </div>

          {note && (
            <p
              className={cn(
                "mt-1.5 text-[10px] leading-4",
                missing ? "italic text-slate-600" : "text-slate-500"
              )}
            >
              {note}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
