import { useEffect, useRef, useState } from "react";
import { useInView, useReducedMotion } from "framer-motion";
import { cn } from "../../lib/utils";

// React Bits Count Up, implemented with requestAnimationFrame.
export function CountUp({
  from = 0,
  to = 100,
  duration = 1.4,
  decimals = 0,
  prefix = "",
  suffix = "",
  className,
  startWhen = true,
}) {
  const ref = useRef(null);
  const inView = useInView(ref, { once: true, amount: 0.35 });
  const reduceMotion = useReducedMotion();
  const [value, setValue] = useState(from);

  useEffect(() => {
    if (!startWhen) {
      setValue(from);
      return undefined;
    }

    if (!inView) return undefined;

    if (reduceMotion) {
      setValue(to);
      return undefined;
    }

    let frame;
    const start = performance.now();

    function tick(now) {
      const progress = Math.min((now - start) / (duration * 1000), 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      setValue(from + (to - from) * eased);
      if (progress < 1) frame = requestAnimationFrame(tick);
    }

    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [inView, from, to, duration, startWhen, reduceMotion]);

  return (
    <span ref={ref} className={cn("tabular-nums", className)}>
      {prefix}
      {value.toFixed(decimals)}
      {suffix}
    </span>
  );
}
