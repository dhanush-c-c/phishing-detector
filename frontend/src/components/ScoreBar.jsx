import { pct } from "../theme";

export default function ScoreBar({ label, score, weight, color, note, icon }) {
  const value = Math.min(Math.max(Number(score) || 0, 0), 1);
  const unavailable = note !== undefined;

  return (
    <div>
      <div className="flex items-baseline justify-between mb-1.5">
        <span className="text-xs font-medium text-slate-700 flex items-center gap-1.5">
          {icon && <span>{icon}</span>}
          {label}
          {weight != null && (
            <span className="text-[10px] font-normal text-slate-400">
              weight {Math.round(weight * 100)}%
            </span>
          )}
        </span>
        <span className="text-xs font-semibold tabular-nums text-slate-800">
          {unavailable ? "—" : pct(value)}
        </span>
      </div>
      <div className="h-2 rounded-full bg-slate-200 overflow-hidden">
        <div
          className={`h-2 rounded-full transition-all duration-700 ease-out ${color}`}
          style={{ width: unavailable ? "0%" : `${value * 100}%` }}
        />
      </div>
      {unavailable && (
        <p className="mt-1 text-[11px] text-slate-400 italic">{note}</p>
      )}
    </div>
  );
}
