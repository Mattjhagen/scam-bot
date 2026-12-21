FROM python:3.12-slim AS base

RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg \
    espeak-ng \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd -r scambot && useradd -r -g scambot --no-create-home --shell /usr/sbin/nologin scambot && mkdir -p /home/scambot && chown scambot:scambot /home/scambot

# requirements-lite.txt = fast install, no Torch (best for R510 / small cloud VMs, hosted TTS)
# requirements.txt      = full install with local Kokoro/Piper TTS
ARG REQUIREMENTS=requirements.txt
COPY requirements.txt requirements-lite.txt ./
RUN pip install --no-cache-dir -r ${REQUIREMENTS}

FROM base AS runtime

COPY . .
RUN mkdir -p /app/data /app/src/data && chown -R scambot:scambot /app && chmod 700 /app/data

USER scambot

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request, json; r=urllib.request.urlopen('http://localhost:8000/health', timeout=5); data=json.load(r); exit(0 if data.get('status')=='healthy' else 1)" || exit 1

# --proxy-headers only trusts the proxy IPs given by --forwarded-allow-ips (set in compose or command).
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=127.0.0.1"]
