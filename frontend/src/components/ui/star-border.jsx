import { cn } from "../../lib/utils";

// React Bits Star Border: https://www.reactbits.dev/components/star-border
export function StarBorder({
  as: Component = "div",
  children,
  className,
  innerClassName,
  color = "#22d3ee",
  speed = "8s",
  borderRadius = "1.75rem",
  ...props
}) {
  const glow = `radial-gradient(circle, ${color}, transparent 12%)`;

  return (
    <Component
      className={cn("star-border-container", className)}
      style={{
        "--border-radius": borderRadius,
        "--duration": speed,
      }}
      {...props}
    >
      <span
        className="border-gradient-bottom"
        style={{ background: glow, animationDuration: speed }}
        aria-hidden="true"
      />
      <span
        className="border-gradient-top"
        style={{ background: glow, animationDuration: speed }}
        aria-hidden="true"
      />
      <div className={cn("inner-content", innerClassName)}>{children}</div>
    </Component>
  );
}
