import { Fragment } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { cn } from "../../lib/utils";

// Aceternity UI Text Generate Effect, adapted for the hero subheading.
export function TextGenerateEffect({
  words,
  className,
  duration = 0.45,
  delay = 0.25,
  filter = true,
}) {
  const reduceMotion = useReducedMotion();
  const wordsArray = words.split(" ");

  return (
    <motion.p
      className={cn("font-normal", className)}
      initial={reduceMotion ? false : "hidden"}
      animate={reduceMotion ? false : "visible"}
      variants={{
        hidden: {},
        visible: {
          transition: { staggerChildren: 0.035, delayChildren: delay },
        },
      }}
    >
      {wordsArray.map((word, index) => (
        <Fragment key={`${word}-${index}`}>
          <motion.span
            className="inline-block"
            variants={{
              hidden: {
                opacity: 0,
                y: 8,
                filter: filter ? "blur(8px)" : "none",
              },
              visible: {
                opacity: 1,
                y: 0,
                filter: "blur(0px)",
                transition: { duration },
              },
            }}
          >
            {word}
          </motion.span>
          {index < wordsArray.length - 1 ? " " : null}
        </Fragment>
      ))}
    </motion.p>
  );
}
