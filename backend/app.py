"""
FastAPI application - REST interface for the phishing detector.

Endpoints
---------
GET  /health                 liveness probe
GET  /api/v1/model           model version + training metrics
POST /api/v1/analyze         analyse a single URL
POST /api/v1/analyze/batch   analyse up to 10 URLs (PRD FR-01)
GET  /api/v1/signals         behavioral signal definitions (for the UI)

Error codes follow PRD section 10.1.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

# Make `backend.*` / `ml.*` importable when run as `python backend/app.py`
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, HTTPException  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

from backend import config  # noqa: E402
from backend.engines.behavior_engine import SIGNAL_META, SIGNAL_WEIGHTS  # noqa: E402
from backend.engines.url_engine import is_model_ready, model_info  # noqa: E402
from backend.engines.visual_engine import (  # noqa: E402
    BRANDS,
    reference_database_ready,
)
from backend.fusion import analyze  # noqa: E402
from backend.security import BlockedTarget, validate_target  # noqa: E402

app = FastAPI(
    title="Phishing Detector API",
    description=(
        "Multi-layer phishing detection: ML URL analysis, behavioral browser "
        "inspection, and ORB + SSIM visual fingerprinting."
    ),
    version="1.0.0",
)

# ---- CORS: allow the React dev server (and any localhost origin) ----------
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------------------------------------------------
# Schemas
# --------------------------------------------------------------------------

class AnalyzeOptions(BaseModel):
    skip_visual: bool = Field(False, description="Skip screenshot capture")
    skip_behavior: bool = Field(False, description="Skip the Selenium layer")
    include_features: bool = Field(True, description="Return all 48 raw features")
    include_whois: bool = Field(False, description="Add a WHOIS lookup (slow)")
    timeout: int = Field(config.PAGE_LOAD_TIMEOUT, ge=1, le=60)


class AnalyzeRequest(BaseModel):
    url: str = Field(..., description="URL to analyse")
    options: AnalyzeOptions = Field(default_factory=AnalyzeOptions)


class BatchAnalyzeRequest(BaseModel):
    # No max_length here on purpose: the handler must return the PRD's
    # 429 RATE_LIMIT_EXCEEDED, whereas pydantic would reject with a 422.
    urls: list[str] = Field(..., min_length=1)
    options: AnalyzeOptions = Field(default_factory=AnalyzeOptions)


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------

class ApiError(HTTPException):
    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(
            status_code=status_code,
            detail={"error_code": code, "message": message},
        )


def normalise_url(raw: str) -> str:
    """Add a scheme if missing, then validate."""
    url = (raw or "").strip()
    if not url:
        raise ApiError(400, "INVALID_URL", "URL must not be empty")
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    if not parsed.netloc or "." not in parsed.netloc.split(":")[0]:
        raise ApiError(400, "INVALID_URL",
                       f"'{raw}' is not a valid HTTP(S) URL")
    if any(c.isspace() for c in url):
        raise ApiError(400, "INVALID_URL", "URL must not contain whitespace")
    return url


def check_domain_resolves(url: str) -> bool:
    """SSRF-gate a URL and report whether the target is reachable.

    Delegates the address policy to :func:`backend.security.validate_target`,
    which fails closed. Raises :class:`ApiError` for a blocked address or, in
    strict DNS mode, an unresolvable host (PRD 422). Otherwise returns whether
    the host resolved, so the caller can degrade to a structural analysis.
    """
    try:
        validate_target(url, allow_private=config.ALLOW_PRIVATE_TARGETS)
        return True
    except BlockedTarget as exc:
        if exc.code == "INVALID_URL":
            raise ApiError(400, "INVALID_URL", exc.message)
        if exc.code == "BLOCKED_ADDRESS":
            raise ApiError(422, "BLOCKED_ADDRESS", exc.message)
        # UNRESOLVABLE_DOMAIN: strict mode restores the PRD's 422; by default a
        # dead domain is still analysed structurally (a dead domain is itself
        # informative, and refusing to answer helps nobody).
        if config.STRICT_DNS:
            raise ApiError(422, "UNRESOLVABLE_DOMAIN", exc.message)
        return False


def _warn_if_private_targets_allowed() -> None:
    """Loud startup warning when the SSRF guard is switched off."""
    if config.ALLOW_PRIVATE_TARGETS:
        print(
            "\n" + "!" * 72 + "\n"
            "WARNING: PD_ALLOW_PRIVATE_TARGETS=1 - SSRF protection is DISABLED.\n"
            "Private/reserved addresses (localhost, 10.x, 169.254.x, ...) will be\n"
            "fetched by the browser. This is for local testing only and must\n"
            "NEVER be enabled in the demo image.\n" + "!" * 72 + "\n",
            file=sys.stderr,
        )


_warn_if_private_targets_allowed()


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------

@app.get("/health", tags=["system"])
async def health() -> dict:
    return {
        "status": "ok",
        "model_ready": is_model_ready(),
        "visual_reference_db": reference_database_ready(),
        "whitelist_entries": _whitelist_count(),
    }


@app.get("/api/v1/model", tags=["system"])
async def model_endpoint() -> dict:
    info = model_info()
    info["model_ready"] = is_model_ready()
    info["reference_brands"] = len(BRANDS)
    info["visual_reference_db"] = reference_database_ready()
    return info


@app.get("/api/v1/signals", tags=["system"])
async def signals_endpoint() -> dict:
    """Behavioral signal catalogue - drives the frontend breakdown panel."""
    return {
        "signals": [
            {
                "signal": name,
                "label": SIGNAL_META.get(name, {}).get(
                    "label", name.replace("_", " ").title()),
                "severity": SIGNAL_META.get(name, {}).get("severity", "medium"),
                "detail": SIGNAL_META.get(name, {}).get("detail", ""),
                "weight": weight,
            }
            for name, weight in SIGNAL_WEIGHTS.items()
        ],
        "total_weight": round(sum(SIGNAL_WEIGHTS.values()), 4),
    }


@app.post("/api/v1/analyze", tags=["analysis"])
async def analyze_endpoint(req: AnalyzeRequest) -> dict:
    url = normalise_url(req.url)

    if not is_model_ready():
        raise ApiError(
            500, "ANALYSIS_FAILED",
            "ML model not trained. Run `python -m ml.build_dataset` then "
            "`python -m ml.train`.",
        )

    options = req.options.model_dump()
    dns_resolved = True

    # The browser layers need a live host. If DNS fails we degrade to a
    # structural (ML) analysis instead of refusing to answer.
    if not (options.get("skip_behavior") and options.get("skip_visual")):
        dns_resolved = check_domain_resolves(url)
        if not dns_resolved:
            options["skip_behavior"] = True
            options["skip_visual"] = True

    try:
        result = analyze(url, options)
        result["dns_resolved"] = dns_resolved
        if not dns_resolved:
            result.setdefault("layer_errors", {})["dns"] = (
                "Domain does not resolve - browser and visual layers skipped"
            )
        return result
    except TimeoutError:
        raise ApiError(408, "TIMEOUT", "Page load exceeded the configured timeout")
    except ValueError as exc:
        raise ApiError(400, "INVALID_URL", str(exc))
    except Exception as exc:
        raise ApiError(500, "ANALYSIS_FAILED",
                       f"{type(exc).__name__}: {exc}")


@app.post("/api/v1/analyze/batch", tags=["analysis"])
async def analyze_batch_endpoint(req: BatchAnalyzeRequest) -> dict:
    urls = [normalise_url(u) for u in req.urls]
    if len(urls) > config.MAX_BATCH_SIZE:
        raise ApiError(429, "RATE_LIMIT_EXCEEDED",
                       f"Maximum {config.MAX_BATCH_SIZE} URLs per request")

    if not is_model_ready():
        raise ApiError(500, "ANALYSIS_FAILED", "ML model not trained")

    base_options = req.options.model_dump()

    try:
        results = []
        for url in urls:
            options = dict(base_options)
            dns_resolved = True
            if not (options.get("skip_behavior") and options.get("skip_visual")):
                dns_resolved = check_domain_resolves(url)
                if not dns_resolved:
                    options["skip_behavior"] = True
                    options["skip_visual"] = True

            result = analyze(url, options)
            result["dns_resolved"] = dns_resolved
            if not dns_resolved:
                result.setdefault("layer_errors", {})["dns"] = (
                    "Domain does not resolve - browser and visual layers skipped"
                )
            results.append(result)

        return {
            "count": len(results),
            "results": results,
            "analyzed_at": datetime.now(timezone.utc).isoformat(
                timespec="seconds"),
        }
    except ApiError:
        raise
    except Exception as exc:
        raise ApiError(500, "ANALYSIS_FAILED",
                       f"{type(exc).__name__}: {exc}")


def _whitelist_count() -> int:
    try:
        if not os.path.exists(config.WHITELIST_FILE):
            return 0
        with open(config.WHITELIST_FILE, "r", encoding="utf-8") as fh:
            return sum(
                1 for line in fh
                if line.strip() and not line.strip().startswith("#")
            )
    except Exception:
        return 0


# --------------------------------------------------------------------------
# Optional: serve the built React app so the whole thing runs on one port
# --------------------------------------------------------------------------

FRONTEND_DIST = os.path.join(config.BASE_DIR, "frontend", "dist")

if os.path.isdir(FRONTEND_DIST):
    app.mount("/assets", StaticFiles(
        directory=os.path.join(FRONTEND_DIST, "assets")), name="assets")

    @app.get("/", include_in_schema=False)
    async def serve_index():
        index = os.path.join(FRONTEND_DIST, "index.html")
        if os.path.exists(index):
            return FileResponse(index)
        return JSONResponse({"detail": "frontend not built"}, status_code=404)


if __name__ == "__main__":
    import uvicorn

    config.ensure_dirs()
    uvicorn.run(app, host="127.0.0.1", port=8000)
