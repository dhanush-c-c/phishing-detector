"""
Pre-flight check for a fresh clone.

Three things about this repository are easy to get wrong, and each one fails in
a way that is hard to diagnose from the app's own error:

  1. **Git LFS.** ``ml/models/rf_model.pkl`` is stored with Git LFS. If the
     clone was made without ``git lfs install``, the file is a ~130-byte text
     pointer and the API refuses to start.
  2. **The visual reference database.** It ships with the repo; the visual
     layer reports ``no_reference_db`` if the screenshots are missing.
  3. **Chrome.** The behavioral and visual layers need it. Without it the app
     still works, but only Layer 1 runs.

Run it after ``pip install -r requirements.txt``:

    python scripts/setup.py                    # report only
    python scripts/setup.py --build-reference  # capture any missing screenshots
    python scripts/setup.py --strict           # warnings fail the check (CI)

Exit code is 0 when every required check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MODEL_PATH = os.path.join(ROOT, "ml", "models", "rf_model.pkl")
FEATURE_NAMES_PATH = os.path.join(ROOT, "ml", "models", "feature_names.pkl")
REFERENCE_DIR = os.path.join(ROOT, "screenshots", "reference")
DIST_INDEX = os.path.join(ROOT, "frontend", "dist", "index.html")

# Every Git LFS pointer starts with this line.
LFS_POINTER_PREFIX = b"version https://git-lfs.github.com/spec/v1"

# Number of brands in BRANDS, used when the backend cannot be imported.
EXPECTED_BRANDS = 30

# Pickle protocol 2+ streams start with PROTO, i.e. the byte 0x80. joblib uses
# the same framing for a single estimator.
PICKLE_PROTO = b"\x80"

CHROME_NAMES = ("google-chrome", "google-chrome-stable", "chromium",
                "chromium-browser", "chrome")


# ---------------------------------------------------------------------------
# Checks - each returns (status, detail) with status in {"ok", "warn", "fail"}
# ---------------------------------------------------------------------------

def is_lfs_pointer(path: str, probe: int = 200) -> bool:
    """True if ``path`` is an unresolved Git LFS pointer, not real content."""
    try:
        with open(path, "rb") as fh:
            return fh.read(probe).lstrip().startswith(LFS_POINTER_PREFIX)
    except OSError:
        return False


def check_model(path: str = MODEL_PATH) -> tuple[str, str]:
    if not os.path.exists(path):
        return "fail", f"missing: {_rel(path)}"

    if is_lfs_pointer(path):
        return ("fail",
                "is a Git LFS pointer, not the model - run: "
                "git lfs install && git lfs pull")

    size_mb = os.path.getsize(path) / (1024 * 1024)
    if size_mb < 1:
        return "fail", f"unexpectedly small ({size_mb * 1024:.0f} KB) - the file is truncated"

    try:
        with open(path, "rb") as fh:
            magic = fh.read(1)
    except OSError as exc:
        return "fail", f"unreadable: {exc}"

    if magic != PICKLE_PROTO:
        return ("warn",
                f"{size_mb:.1f} MB but not a pickle stream - the model may not load")

    return "ok", f"{size_mb:.1f} MB, not an LFS pointer"


def check_feature_names(path: str = FEATURE_NAMES_PATH) -> tuple[str, str]:
    try:
        import joblib

        names = joblib.load(path)
    except FileNotFoundError:
        return "fail", f"missing: {_rel(path)}"
    except Exception as exc:  # noqa: BLE001 - surface any load failure
        return "fail", f"cannot load: {exc}"

    if not isinstance(names, list) or not names:
        return "fail", "unexpected structure - expected a list of feature names"
    return "ok", f"{len(names)} feature names"


def reference_images(path: str = REFERENCE_DIR) -> list[str]:
    """Reference screenshots that exist and are not empty."""
    try:
        names = os.listdir(path)
    except OSError:
        return []
    return sorted(n for n in names
                  if n.lower().endswith(".png")
                  and os.path.getsize(os.path.join(path, n)) > 0)


def check_references(path: str = REFERENCE_DIR) -> tuple[str, str]:
    images = reference_images(path)
    if not images:
        return ("warn",
                "none found - the visual layer will be disabled. "
                "Run: python scripts/setup.py --build-reference")

    # Some brands (auth-walled login pages) are not capturable; a partial set is
    # normal, not a broken install. Only a near-empty database is suspicious.
    expected = expected_brand_count()
    detail = f"{len(images)} screenshots for up to {expected} brands"
    if len(images) < min(10, expected):
        return "warn", f"only {detail} - the visual layer will be weak"
    return "ok", detail


def git_lfs_version(timeout: int = 15) -> str | None:
    """Version of the git-lfs client on PATH, or None."""
    try:
        proc = subprocess.run(["git", "lfs", "version"], capture_output=True,
                              text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    first_line = (proc.stdout or "").strip().splitlines()
    return first_line[0] if first_line else "installed"


def find_chrome() -> str | None:
    """Best-effort Chrome/Chromium lookup. Selenium Manager does its own scan."""
    explicit = os.environ.get("PD_CHROMEDRIVER", "").strip()
    if explicit and os.path.exists(explicit):
        return explicit

    for name in CHROME_NAMES:
        found = shutil.which(name)
        if found:
            return found

    candidates = []
    if os.name == "nt":
        for base in (os.environ.get("PROGRAMFILES", r"C:\Program Files"),
                     os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
                     os.environ.get("LOCALAPPDATA", "")):
            if base:
                candidates.append(os.path.join(base, "Google", "Chrome",
                                               "Application", "chrome.exe"))
    else:
        candidates += ["/usr/bin/google-chrome", "/usr/bin/chromium",
                       "/usr/bin/chromium-browser",
                       "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]

    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def expected_brand_count() -> int:
    """len(BRANDS) from the visual engine, falling back to the known count."""
    try:
        if ROOT not in sys.path:
            sys.path.insert(0, ROOT)
        from backend.engines.visual_engine import BRANDS  # noqa: PLC0415

        return len(BRANDS)
    except Exception:  # noqa: BLE001 - the check must not depend on imports
        return EXPECTED_BRANDS


def check_python() -> tuple[str, str]:
    major, minor = sys.version_info[:2]
    if (major, minor) < (3, 12):
        return ("fail",
                f"{major}.{minor} - the pinned dependencies (numpy 2.5, pandas 3.0) "
                "need Python 3.12 or newer")
    return "ok", f"{major}.{minor}"


def check_frontend(dist_index: str = DIST_INDEX) -> tuple[str, str]:
    if os.path.exists(dist_index):
        return "ok", "frontend/dist is built"
    return ("warn",
            "frontend/dist is not built - http://127.0.0.1:8000 will 404 until "
            "you run 'npm run build' in frontend/ and restart the API")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

_MARKERS = {"ok": "[ ok ]", "warn": "[warn]", "fail": "[fail]"}


def _rel(path: str) -> str:
    try:
        return os.path.relpath(path, ROOT).replace(os.sep, "/")
    except ValueError:
        return path


def _print(status: str, label: str, detail: str = "") -> None:
    line = f"{_MARKERS[status]} {label}"
    if detail:
        line = f"{line:<34} {detail}"
    print(line)


def run_checks(build_reference: bool = False) -> tuple[bool, bool]:
    """Print every check. Returns (has_failure, has_warning)."""
    print(f"[setup] checking a checkout of {ROOT}\n")

    checks = [
        ("Python", check_python()),
        ("Model", check_model()),
        ("Feature names", check_feature_names()),
    ]

    lfs = git_lfs_version()
    model_failed = checks[1][1][0] == "fail"
    if lfs:
        checks.append(("Git LFS", ("ok", lfs)))
    else:
        checks.append(("Git LFS", ("fail" if model_failed else "warn",
                                   "git-lfs is not installed - the model cannot "
                                   "be fetched (https://git-lfs.com)")))

    chrome = find_chrome()
    checks.append(("Chrome", ("ok", _short_path(chrome)) if chrome else
                   ("warn", "not found - the behavioral and visual layers will "
                            "be skipped (ML-only verdicts)")))

    checks.append(("Visual reference DB", check_references()))
    checks.append(("Frontend bundle", check_frontend()))

    has_failure = has_warning = False
    for label, (status, detail) in checks:
        _print(status, label, detail)
        has_failure |= status == "fail"
        has_warning |= status == "warn"

    if build_reference and not reference_images():
        print("\n[setup] capturing the reference database - this drives a real "
              "browser and takes a few minutes...\n")
        script = os.path.join(ROOT, "scripts", "build_reference_db.py")
        subprocess.run([sys.executable, script], check=False)
        status, detail = check_references()
        _print(status, "Visual reference DB", detail)
        has_failure |= status == "fail"
        has_warning |= status == "warn"

    print()
    if has_failure:
        print("[setup] fix the failures above before starting the API.")
    elif has_warning:
        print("[setup] usable. The warnings are degraded features, not blockers.")
    else:
        print("[setup] everything is in place. Start the API with:")
        print("        python -m uvicorn backend.app:app --port 8000")

    return has_failure, has_warning


def _short_path(path: str) -> str:
    if len(path) <= 48:
        return path
    return "..." + path[-45:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify that this checkout can run the phishing detector.")
    parser.add_argument("--build-reference", action="store_true",
                        help="capture the reference screenshots if none exist")
    parser.add_argument("--strict", action="store_true",
                        help="treat warnings as failures (for CI)")
    args = parser.parse_args(argv)

    has_failure, has_warning = run_checks(build_reference=args.build_reference)
    if has_failure or (args.strict and has_warning):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
