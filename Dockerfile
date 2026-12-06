# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------- build
FROM node:24-alpine AS build
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
COPY scripts ./scripts
COPY web ./web

RUN npm run build \
 && npm prune --omit=dev

# -------------------------------------------------------------- runtime
FROM node:24-alpine AS runtime

ENV NODE_ENV=production \
    SHIPCHECK_DATA_DIR=/data \
    SHIPCHECK_HOST=0.0.0.0 \
    SHIPCHECK_PORT=4173

WORKDIR /app

COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /app/package.json ./package.json
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN apk add --no-cache su-exec git \
 && chmod +x /usr/local/bin/docker-entrypoint.sh \
 && mkdir -p /data /repos \
 && chown -R node:node /data /repos

VOLUME ["/data"]
EXPOSE 4173

HEALTHCHECK --interval=30s --timeout=4s --start-period=10s \
  CMD wget -qO- http://127.0.0.1:4173/api/health >/dev/null || exit 1

ENTRYPOINT ["docker-entrypoint.sh", "node", "dist/src/cli.js"]
CMD ["serve", "--host", "0.0.0.0", "--allow-remote", "--data-dir", "/data", "--register", "/repos"]
