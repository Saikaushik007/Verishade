FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install system dependencies for libmagic and ffmpeg
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    ffmpeg \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

ARG INSTALL_AI_MODEL=false
COPY requirements-ai.txt .
RUN if [ "$INSTALL_AI_MODEL" = "true" ]; then pip install --no-cache-dir -r requirements-ai.txt; fi

# Create non-root runtime user and pre-create writable vault and model cache directories
RUN groupadd --system verishade \
    && useradd --system --gid verishade --create-home --home-dir /home/verishade verishade \
    && mkdir -p /app/data/evidence_vault /home/verishade/.cache/huggingface \
    && chmod 700 /app/data/evidence_vault \
    && chown -R verishade:verishade /app /home/verishade

COPY --chown=verishade:verishade . .

USER verishade

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/live', timeout=3)"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
