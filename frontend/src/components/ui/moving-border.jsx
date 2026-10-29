import { cn } from "../../lib/utils";

// Aceternity UI Moving Border, implemented as a rotating conic-gradient ring.
export function MovingBorder({
  as: Component = "button",
  children,
  className,
  containerClassName,
  borderClassName,
  borderRadius = "0.875rem",
  duration = 3500,
  ...props
}) {
  return (
    <Component
      className={cn(
        "relative inline-flex overflow-hidden border-0 bg-transparent p-[1px] align-middle",
        containerClassName
      )}
      style={{ borderRadius }}
      {...props}
    >
      <span
        className={cn(
          "pointer-events-none absolute inset-[-200%] animate-[spin_3s_linear_infinite] bg-[conic-gradient(from_0deg,transparent_0deg,transparent_290deg,#22d3ee_330deg,#8b5cf6_360deg)]",
          borderClassName
        )}
        style={{ animationDuration: `${duration}ms` }}
        aria-hidden="true"
      />
      <span
        className={cn(
          "relative z-10 inline-flex items-center justify-center gap-2 bg-[#070b12] font-medium text-white",
          className
        )}
        style={{ borderRadius: `calc(${borderRadius} - 1px)` }}
      >
        {children}
      </span>
    </Component>
  );
}
