import {
  AlertTriangle,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";

const GLYPHS = {
  legitimate: ShieldCheck,
  suspicious: AlertTriangle,
  likely_phishing: ShieldAlert,
  phishing: ShieldX,
  unavailable: HelpCircle,
};

export default function VerdictGlyph({ verdict, className, style }) {
  const Glyph = GLYPHS[verdict] || AlertTriangle;
  return <Glyph className={className} style={style} strokeWidth={1.7} />;
}
