# Multi-stage build for the security proxy sidecar.
# Build:  docker build -f deploy/Dockerfile -t openclaw-security-proxy ..
# (context = packages/security-proxy/)

# ---------------------------------------------------------------------------
# Stage 1: build
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:e5a6db839dc1d56d6e9782bde7d26d8f469532bf4676f426f9b72d487988f9e6 AS builder

RUN corepack enable && corepack prepare pnpm@9.15.4 --activate

WORKDIR /build

# Copy package manifests first for layer caching
COPY package.json pnpm-lock.yaml* ./

# Fail loudly if lockfile is missing or out of sync — no silent fallback
RUN pnpm install --frozen-lockfile

# Copy source and config
COPY tsconfig.json ./
COPY src/ ./src/
COPY config/ ./config/

# Build
RUN pnpm run build

# Prune dev dependencies for a smaller runtime image
RUN pnpm prune --prod

# ---------------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:e5a6db839dc1d56d6e9782bde7d26d8f469532bf4676f426f9b72d487988f9e6 AS runtime

# Non-root user (node is built into the node image, UID 1000)
USER node
WORKDIR /app

# Copy built output and production deps (needed if tsdown externalizes packages)
COPY --from=builder --chown=node:node /build/dist ./dist
COPY --from=builder --chown=node:node /build/node_modules ./node_modules
COPY --from=builder --chown=node:node /build/package.json ./package.json

# Copy default config (can be overridden via volume mount at /app/config)
COPY --from=builder --chown=node:node /build/config ./config

# Proxy port + Admin port
EXPOSE 9999 9998

# Config directory — mount a volume here to override defaults
ENV PROXY_CONFIG_DIR=/app/config

# Use Docker's --init (or compose init: true) for signal handling —
# no tini installed in the image to keep it minimal.
CMD ["node", "dist/index.js"]
