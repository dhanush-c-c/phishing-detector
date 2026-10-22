import { useRef, useState } from "react";
import { cn } from "../../lib/utils";

// React Bits Spotlight Card: https://www.reactbits.dev/components/spotlight-card
export function SpotlightCard({
  children,
  className,
  spotlightColor = "rgba(34,211,238,0.16)",
}) {
  const cardRef = useRef(null);
  const [position, setPosition] = useState({ x: 0, y: 0 });
  const [opacity, setOpacity] = useState(0);

  function handleMouseMove(event) {
    const rect = cardRef.current?.getBoundingClientRect();
    if (!rect) return;
    setPosition({
      x: event.clientX - rect.left,
      y: event.clientY - rect.top,
    });
  }

  return (
    <div
      ref={cardRef}
      onMouseMove={handleMouseMove}
      onMouseEnter={() => setOpacity(1)}
      onMouseLeave={() => setOpacity(0)}
      onFocus={() => setOpacity(1)}
      onBlur={() => setOpacity(0)}
      className={cn(
        "group relative overflow-hidden rounded-2xl border border-white/10 bg-white/[0.025]",
        className
      )}
    >
      <div
        className="pointer-events-none absolute inset-0 transition-opacity duration-300"
        style={{
          opacity,
          background: `radial-gradient(420px circle at ${position.x}px ${position.y}px, ${spotlightColor}, transparent 45%)`,
        }}
        aria-hidden="true"
      />
      <div className="relative z-10">{children}</div>
    </div>
  );
}
