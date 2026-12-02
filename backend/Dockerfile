FROM python:3.11-slim

WORKDIR /app

# Install system dependencies for libmagic and ffmpeg
RUN apt-get update && apt-get install -y \
    libmagic1 \
    ffmpeg \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

ARG INSTALL_AI_MODEL=false
COPY requirements-ai.txt .
RUN if [ "$INSTALL_AI_MODEL" = "true" ]; then pip install --no-cache-dir -r requirements-ai.txt; fi

COPY . .

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
