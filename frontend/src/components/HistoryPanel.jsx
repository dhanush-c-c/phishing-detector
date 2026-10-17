import { pct, verdictStyle } from "../theme";

export default function HistoryPanel({ history, onSelect }) {
  if (!history?.length) return null;

  return (
    <div className="card p-5">
      <h3 className="text-xs font-semibold text-slate-700 mb-3">
        Recent analyses
      </h3>
      <ul className="space-y-1">
        {history.map((item) => {
          const v = verdictStyle(item.verdict);
          return (
            <li key={item.url}>
              <button
                onClick={() => onSelect(item.url)}
                className="w-full flex items-center gap-3 rounded-lg px-3 py-2
                           hover:bg-slate-50 transition-colors text-left"
              >
                <span className="text-sm shrink-0">{v.icon}</span>
                <span className="flex-1 min-w-0 text-xs text-slate-600 truncate">
                  {item.url}
                </span>
                <span className={`chip ${v.badge} shrink-0`}>
                  {pct(item.confidence)}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
