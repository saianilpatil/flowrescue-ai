FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir 'semgrep==1.186.0'

ENV PATH="/opt/semgrep/bin:${PATH}" \
    NODE_ENV=production \
    NODE_OPTIONS="--max-old-space-size=160" \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY . .
RUN semgrep --version && node --check index.js

USER node
EXPOSE 10000
CMD ["node", "index.js"]
