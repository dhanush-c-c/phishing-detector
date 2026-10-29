import { cn } from "../../lib/utils";

// Aceternity UI Meteors, reduced to a deterministic CSS-only field.
export function Meteors({ number = 12, className }) {
  const meteors = Array.from({ length: number }, (_, index) => ({
    left: `${(index * 17 + 4) % 100}%`,
    delay: `${(index % 5) * 0.9}s`,
    duration: `${4.5 + (index % 4)}s`,
  }));

  return (
    <div
      className={cn(
        "pointer-events-none absolute inset-0 overflow-hidden",
        className
      )}
      aria-hidden="true"
    >
      {meteors.map((meteor, index) => (
        <span
          key={index}
          className="meteor"
          style={{
            left: meteor.left,
            animationDelay: meteor.delay,
            animationDuration: meteor.duration,
          }}
        />
      ))}
    </div>
  );
}
