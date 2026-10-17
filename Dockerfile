# Phishing Website Detector - single image, single port.
#
# Layers 2 and 3 drive a real headless Chrome, so the browser and a
# version-matched ChromeDriver are baked into the image. The ChromeDriver is
# downloaded at build time and cached, so the running container never needs
# network access to start a browser.
#
#   docker build -t phishing-detector .
#   docker run --rm -p 8000:8000 phishing-detector
#   open http://127.0.0.1:8000

# --------------------------------------------------------------------------
# Stage 1 - build the React bundle
# --------------------------------------------------------------------------
FROM node:22-alpine AS frontend

WORKDIR /ui

# Install dependencies first so the layer is cached across source changes.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build


# --------------------------------------------------------------------------
# Stage 2 - runtime
# --------------------------------------------------------------------------
FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# --------------------------------------------------------------------------
# Google Chrome (stable) + the shared libraries it needs in a headless image
# --------------------------------------------------------------------------
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg \
        fonts-liberation fonts-noto-color-emoji \
        libasound2 libatk-bridge2.0-0 libatk1.0-0 libatspi2.0-0 \
        libcairo2 libcups2 libdbus-1-3 libdrm2 libgbm1 libglib2.0-0 \
        libnspr4 libnss3 libpango-1.0-0 libx11-6 libxcb1 libxcomposite1 \
        libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 \
        libxshmfence1 xdg-utils \
    && install -d -m 0755 /etc/apt/keyrings \
    && curl -fsSL https://dl.google.com/linux/linux_signing_key.pub \
         | gpg --dearmor -o /etc/apt/keyrings/google-chrome.gpg \
    && echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/google-chrome.gpg] \
http://dl.google.com/linux/chrome/deb/ stable main" \
         > /etc/apt/sources.list.d/google-chrome.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends google-chrome-stable \
    && rm -rf /var/lib/apt/lists/*

# --------------------------------------------------------------------------
# Python dependencies
# --------------------------------------------------------------------------
WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Warm webdriver-manager's cache so the container can launch Chrome offline.
RUN python -c "\
from webdriver_manager.chrome import ChromeDriverManager; \
print('chromedriver cached at:', ChromeDriverManager().install())"

# --------------------------------------------------------------------------
# Application
# --------------------------------------------------------------------------
COPY backend/     ./backend/
COPY ml/          ./ml/
COPY data/        ./data/
COPY screenshots/ ./screenshots/

# The built UI, served by FastAPI at "/" so the whole app runs on one port.
COPY --from=frontend /ui/dist ./frontend/dist

# Layer 2/3 runtime configuration.
#   PD_CHROMEDRIVER - use the cached driver, never download at runtime
#   PD_HEADLESS=1   - no display in the container
#   PD_SETTLE       - JS render wait before the DOM/screenshot are read
ENV PD_HEADLESS=1 \
    PD_SETTLE=2 \
    PD_FUSION_TIMEOUT=45

# Run as a non-root user; Chrome is launched with --no-sandbox (see
# behavior_engine.create_driver), which is required inside containers.
RUN useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /app/screenshots/cache \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "\
import urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "backend.app:app", "--host", "0.0.0.0", "--port", "8000"]
