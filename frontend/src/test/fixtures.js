// API-response fixtures for the report tests. Shapes follow backend/fusion.py.

export const fullResult = {
  url: "https://example.com/login?next=/account",
  verdict: "suspicious",
  verdict_label: "Proceed with caution",
  color: "amber",
  confidence: 0.6234,
  confidence_pct: "62% Suspicious",
  scores: {
    url_score: 0.81,
    behavior_score: 0.55,
    visual_score: 0.42,
    visual_raw_score: 0.42,
  },
  weights: { url: 0.4, behavior: 0.4, visual: 0.2 },
  effective_weights: { url: 0.4, behavior: 0.4, visual: 0.2 },
  layers_available: { url: true, behavior: true, visual: true },
  layers_used: 3,
  partial_analysis: false,
  dns_resolved: true,
  layer_errors: {},
  analysis_note: "",
  url_signals: [
    {
      feature: "url_length",
      value: 42,
      importance: 0.1234,
      contribution: 0.08,
      legit_median: 30,
    },
    { feature: "num_dots", value: 3, importance: 0.05 },
  ],
  behavioral_signals: [
    {
      signal: "external_form_action",
      label: "External form action",
      severity: "high",
      detail: "Login form posts to another domain.",
      weight: 0.2,
      triggered: true,
    },
    {
      signal: "hidden_iframe",
      label: "Hidden iframe",
      severity: "medium",
      detail: "No hidden iframe detected.",
      weight: 0.1,
      triggered: false,
    },
  ],
  visual_match: {
    status: "ok",
    matched_brand: "PayPal",
    visual_score: 0.42,
    orb_ratio: 0.35,
    ssim: 0.61,
    reference_count: 12,
    target_keypoints: 240,
    matches: [
      { brand: "PayPal", combined: 0.42 },
      { brand: "Other", combined: 0.1 },
    ],
  },
  explanations: [
    "URL structure: url length = 42 (typical safe value: 30)",
  ],
  whitelisted: false,
  model: {
    model_version: "rf-v1.0",
    trained_at: "2026-01-01T00:00:00+00:00",
    algorithm: "RandomForestClassifier",
    n_features: 48,
  },
  analyzed_at: "2026-11-14T05:30:00+00:00",
  latency_ms: 1234.5,
};

export const urlOnlyResult = {
  ...fullResult,
  url: "http://paypal-verify-secure.xyz/login",
  verdict: "phishing",
  verdict_label: "Do not visit",
  confidence: 0.91,
  scores: {
    url_score: 0.91,
    behavior_score: 0.0,
    visual_score: 0.0,
    visual_raw_score: 0.0,
  },
  layers_available: { url: true, behavior: false, visual: false },
  layers_used: 1,
  partial_analysis: true,
  dns_resolved: false,
  layer_errors: {
    dns: "Domain does not resolve - browser and visual layers skipped",
    behavior: "browser layer disabled",
    visual: "skipped",
  },
  analysis_note:
    "Partial analysis: 1 of 3 layers ran (behavior, visual unavailable). " +
    "Weights were renormalised over the remaining layers.",
  behavioral_signals: [],
  visual_match: {
    status: "skipped",
    matched_brand: null,
    matches: [],
    reference_count: 0,
  },
  whitelisted: false,
};

export const partialResult = {
  ...fullResult,
  url: "https://example.org/account",
  verdict: "likely_phishing",
  verdict_label: "High risk detected",
  confidence: 0.77,
  scores: {
    url_score: 0.7,
    behavior_score: 0.85,
    visual_score: 0.0,
    visual_raw_score: 0.0,
  },
  layers_available: { url: true, behavior: true, visual: false },
  layers_used: 2,
  partial_analysis: true,
  dns_resolved: true,
  layer_errors: { visual: "no_reference_db" },
  analysis_note:
    "Partial analysis: 2 of 3 layers ran (visual unavailable). Weights were " +
    "renormalised over the remaining layers.",
  visual_match: {
    status: "no_reference_db",
    matched_brand: null,
    matches: [],
    reference_count: 0,
  },
  whitelisted: false,
};

export const whitelistedResult = {
  ...fullResult,
  url: "https://www.google.com/",
  verdict: "legitimate",
  verdict_label: "Safe to visit",
  confidence: 0.05,
  scores: {
    url_score: 0.05,
    behavior_score: 0.0,
    visual_score: 0.0,
    visual_raw_score: 0.0,
  },
  layers_available: { url: true, behavior: true, visual: true },
  layers_used: 3,
  partial_analysis: false,
  dns_resolved: true,
  layer_errors: {},
  behavioral_signals: [],
  visual_match: {
    status: "ok",
    matched_brand: null,
    matches: [],
    reference_count: 0,
  },
  whitelisted: true,
};

export const minimalResult = {
  url: "https://example.com/",
  verdict: "suspicious",
  confidence: 0.5,
};

export const maliciousUrlResult = {
  ...fullResult,
  url:
    'https://example.com/<script>alert("xss")</script>' +
    "?q=<img src=x onerror=alert(1)>",
};
