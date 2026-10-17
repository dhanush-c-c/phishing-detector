import axios from "axios";

// In dev, Vite proxies /api -> http://127.0.0.1:8000 (see vite.config.js).
// Override with VITE_API_BASE_URL when the backend lives elsewhere.
const BASE_URL = import.meta.env.VITE_API_BASE_URL || "";

const client = axios.create({
  baseURL: BASE_URL,
  timeout: 90000,
  headers: { "Content-Type": "application/json" },
});

/** Analyse a single URL. */
export async function analyzeUrl(url, options = {}) {
  const { data } = await client.post("/api/v1/analyze", {
    url,
    options: {
      skip_visual: false,
      skip_behavior: false,
      include_features: true,
      ...options,
    },
  });
  return data;
}

/** Analyse up to 10 URLs in one request. */
export async function analyzeBatch(urls, options = {}) {
  const { data } = await client.post("/api/v1/analyze/batch", {
    urls,
    options,
  });
  return data;
}

/** Backend + model health, used to show a status pill. */
export async function getHealth() {
  const { data } = await client.get("/health");
  return data;
}

/** Model version and training metrics. */
export async function getModelInfo() {
  const { data } = await client.get("/api/v1/model");
  return data;
}

/** Turn an axios error into a readable message using the API error contract. */
export function describeError(error) {
  if (error?.response?.data?.detail) {
    const detail = error.response.data.detail;
    if (typeof detail === "string") return detail;
    if (detail.error_code) {
      return `${detail.error_code}: ${detail.message}`;
    }
    if (Array.isArray(detail)) {
      return detail.map((d) => d.msg).join("; ");
    }
  }
  if (error?.code === "ECONNABORTED") {
    return "TIMEOUT: the analysis took too long. Try again or enable " +
           "'Skip visual scan'.";
  }
  if (error?.message?.includes("Network Error")) {
    return "Cannot reach the backend at /api. Is the API running on port 8000?";
  }
  return error?.message || "Unknown error";
}
