// Helpers for the browser-only, printable per-scan report.
//
// Everything here is presentation logic over the existing API response. No
// values are fetched, stored, or sent anywhere.

import { pct } from "../theme";

// Matches the version shown in the app header. The report footer is about the
// detector product, not the ML model (the model version is shown separately).
export const APP_VERSION = "1.0";

const MISSING = "not available";

/**
 * Defang a URL for safe display.
 *
 * - http/https become hxxp/hxxps
 * - dots in the host (including userinfo, if present) become [.]
 *
 * The path/query is left intact: the URL is only ever rendered as text, never
 * as a link, so changing the host is enough to stop accidental clicks.
 */
export function defangUrl(rawUrl) {
  if (rawUrl == null || rawUrl === "") return MISSING;

  const value = String(rawUrl);
  const match = value.match(/^(https?):\/\/([^/?#]*)([\s\S]*)$/i);

  if (!match) {
    // The API normally returns a normalised, absolute URL. If an unusual value
    // arrives, defang every dot rather than returning a potentially live host.
    return value.replace(/\./g, "[.]");
  }

  const scheme = match[1].toLowerCase() === "https" ? "hxxps" : "hxxp";
  const authority = match[2];
  const at = authority.lastIndexOf("@");
  const userinfo = at >= 0 ? authority.slice(0, at + 1) : "";
  const hostPort = at >= 0 ? authority.slice(at + 1) : authority;

  return `${scheme}://${userinfo}${hostPort.replace(/\./g, "[.]")}${match[3]}`;
}

/** Format a Date in the viewer's local timezone, including a timezone name. */
export function formatGeneratedAt(date = new Date()) {
  const value = date instanceof Date ? date : new Date(date);
  if (Number.isNaN(value.getTime())) return MISSING;

  try {
    return new Intl.DateTimeFormat(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      timeZoneName: "short",
    }).format(value);
  } catch {
    // Very old environments: Date#toString still includes the local timezone.
    return value.toString();
  }
}

/** Format an API timestamp (normally ISO-8601 UTC) in local time. */
export function formatTimestamp(value) {
  if (value == null || value === "") return MISSING;
  return formatGeneratedAt(value);
}

/** Format a 0..1 score as a percentage, or "not available" when absent. */
export function formatScore(value) {
  if (value == null || value === "") return MISSING;
  const number = Number(value);
  return Number.isFinite(number) ? pct(number) : String(value);
}

/** Format a number without trailing zero noise. */
export function formatNumber(value, digits = 4) {
  if (value == null || value === "") return MISSING;
  const number = Number(value);
  if (!Number.isFinite(number)) return String(value);
  return number
    .toFixed(digits)
    .replace(/0+$/, "")
    .replace(/\.$/, "");
}

/** Render an arbitrary API value as text without assuming a shape. */
export function formatValue(value) {
  if (value == null || value === "") return MISSING;
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string" || typeof value === "number") {
    return String(value);
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/** Yes / No / not available. */
export function formatBoolean(value) {
  if (value === true) return "Yes";
  if (value === false) return "No";
  return MISSING;
}

export function getModelVersion(result = {}) {
  const version = result?.model?.model_version;
  return version == null || version === "" ? MISSING : String(version);
}

/**
 * The current API response has no decision-threshold field. If a future
 * response adds one (at the top level or under model), show it; otherwise be
 * explicit that it was not supplied.
 */
export function getDecisionThreshold(result = {}) {
  const candidates = [
    result?.decision_threshold,
    result?.threshold,
    result?.model?.decision_threshold,
    result?.model?.threshold,
  ];
  const value = candidates.find((item) => item != null && item !== "");
  if (value == null) return MISSING;
  const number = Number(value);
  return Number.isFinite(number) ? number.toFixed(4) : String(value);
}

/** The badge wording already used by ResultCard. */
export function scoreLabelFor(result = {}) {
  const used =
    result?.layers_used == null ? null : Number(result.layers_used);

  if (Number.isFinite(used) && used === 0) return "Analysis unavailable";
  if (Number.isFinite(used) && used === 1) return "URL-only score";
  if (Number.isFinite(used) && used < 3) {
    return `Partial score (${used} of 3 layers)`;
  }
  return "composite risk score";
}

/**
 * The same partial/unresolved warning the result card shows.
 *
 * Returns null for a complete, resolved analysis. For anything degraded it
 * returns a title and body so the report never presents a bare confident
 * verdict.
 */
export function partialNoticeFor(result = {}) {
  const layerErrors =
    result?.layer_errors && typeof result.layer_errors === "object"
      ? Object.keys(result.layer_errors)
      : [];
  const used =
    result?.layers_used == null ? null : Number(result.layers_used);
  const degraded =
    result?.partial_analysis === true ||
    result?.dns_resolved === false ||
    (Number.isFinite(used) && used < 3) ||
    layerErrors.length > 0;

  if (!degraded) return null;

  if (Number.isFinite(used) && used === 0) {
    return {
      title: "Analysis unavailable",
      body:
        "No analysis layer produced a result, so no risk score could be computed.",
    };
  }

  if (result?.dns_resolved === false) {
    return {
      title: "Domain did not resolve \u2014 URL-only score",
      body:
        "The domain did not resolve, so only the URL structure was analysed. " +
        "Treat this as a URL-only score, not a full page analysis.",
    };
  }

  return {
    title: "Partial analysis \u2014 some layers were unavailable",
    body:
      "One or more analysis layers did not run. The remaining layer weights " +
      "were renormalised so the score stays valid.",
  };
}

/** Layer status wording for the coverage table. */
export function layerStatus(available) {
  if (available === true) return "Ran";
  if (available === false) return "Unavailable";
  return MISSING;
}

/** True when the response did not report enough coverage information. */
export function coverageUnknown(result = {}) {
  return (
    result?.layers_used == null &&
    result?.partial_analysis == null &&
    result?.layers_available == null
  );
}

/**
 * Download the raw API response as JSON. This is entirely local: a Blob URL is
 * created in the browser, clicked once, and revoked. Nothing is uploaded.
 */
export function downloadJson(result) {
  if (typeof document === "undefined" || typeof URL === "undefined") return;
  if (typeof URL.createObjectURL !== "function") return;

  const blob = new Blob([JSON.stringify(result, null, 2)], {
    type: "application/json",
  });
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = `phishing-scan-${new Date()
    .toISOString()
    .replace(/[:.]/g, "-")}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(objectUrl);
}
