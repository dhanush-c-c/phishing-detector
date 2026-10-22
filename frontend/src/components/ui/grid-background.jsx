import { cn } from "../../lib/utils";

// Aceternity UI Grid and Dot Background, adapted for the fixed app backdrop.
export function GridBackground({ className }) {
  return (
    <div
      className={cn(
        "pointer-events-none absolute inset-0 overflow-hidden",
        className
      )}
      aria-hidden="true"
    >
      <div className="absolute inset-0 [background-image:linear-gradient(to_right,rgba(148,163,184,0.10)_1px,transparent_1px),linear-gradient(to_bottom,rgba(148,163,184,0.10)_1px,transparent_1px)] [background-size:72px_72px] [mask-image:radial-gradient(ellipse_at_center,black_18%,transparent_72%)]" />
      <div className="absolute inset-0 opacity-[0.18] [background-image:radial-gradient(rgba(148,163,184,0.55)_1px,transparent_1px)] [background-size:18px_18px] [mask-image:radial-gradient(ellipse_at_center,black_0%,transparent_60%)]" />
      <div className="absolute left-1/2 top-[-22rem] h-[38rem] w-[64rem] -translate-x-1/2 rounded-full bg-cyan-500/10 blur-[150px]" />
      <div className="absolute right-[-12rem] top-20 h-[28rem] w-[28rem] rounded-full bg-violet-500/10 blur-[130px]" />
      <div className="absolute bottom-0 left-1/4 h-[24rem] w-[24rem] rounded-full bg-sky-500/[0.06] blur-[120px]" />
    </div>
  );
}
