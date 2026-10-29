import { cn } from "../../lib/utils";

// React Bits Shiny Text: https://www.reactbits.dev/text-animations/shiny-text
export function ShinyText({ children, className, speed = 5, disabled = false }) {
  return (
    <span
      className={cn("shiny-text", disabled && "shiny-text-disabled", className)}
      style={{ "--shine-speed": `${speed}s` }}
    >
      {children}
    </span>
  );
}
