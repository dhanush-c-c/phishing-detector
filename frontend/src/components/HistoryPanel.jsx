import { AnimatePresence, motion } from "framer-motion";
import { ArrowUpRight, History, Trash2 } from "lucide-react";
import VerdictGlyph from "./VerdictGlyph";
import { pct, verdictStyle } from "../theme";

export default function HistoryPanel({ history, onSelect, onClear }) {
  if (!history?.length) return null;

  return (
    <div className="glass p-5">
      <div className="flex items-center gap-2">
        <History className="h-4 w-4 text-cyan-300" />
        <h3 className="font-display text-sm font-semibold text-white">
          Recent analyses
        </h3>
        {onClear && (
          <button
            onClick={onClear}
            className="ml-auto inline-flex items-center gap-1 rounded-lg px-2 py-1 text-[10px] text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-200"
          >
            <Trash2 className="h-3 w-3" />
            Clear
          </button>
        )}
      </div>

      <ul className="mt-3 space-y-1">
        <AnimatePresence initial={false}>
          {history.map((item) => {
            const v = verdictStyle(item.verdict);
            return (
              <motion.li
                key={item.url}
                layout
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
                exit={{ opacity: 0, height: 0 }}
                transition={{ duration: 0.2 }}
              >
                <button
                  onClick={() => onSelect(item.url)}
                  className="group flex w-full items-center gap-3 rounded-xl px-2.5 py-2 text-left transition-colors hover:bg-white/[0.04]"
                >
                  <span
                    className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border"
                    style={{
                      borderColor: `${v.hex}33`,
                      backgroundColor: `${v.hex}12`,
                    }}
                  >
                    <VerdictGlyph
                      verdict={item.verdict}
                      className="h-3.5 w-3.5"
                      style={{ color: v.hex }}
                    />
                  </span>
                  <span className="min-w-0 flex-1 truncate text-xs text-slate-400 group-hover:text-slate-200">
                    {item.url}
                  </span>
                  <span className={`chip shrink-0 ${v.badge}`}>
                    {pct(item.confidence)}
                  </span>
                  <ArrowUpRight className="h-3.5 w-3.5 shrink-0 text-slate-600 transition-colors group-hover:text-cyan-300" />
                </button>
              </motion.li>
            );
          })}
        </AnimatePresence>
      </ul>
    </div>
  );
}
