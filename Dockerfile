FROM node:24-bookworm-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && mkdir -p /data \
    && chown node:node /data
COPY geo-download.mjs ./
RUN node geo-download.mjs
COPY LICENSE GEO-DATA.md server.mjs auth.mjs store.mjs unifi.mjs ipfix.mjs notify.mjs devices.mjs toplists.mjs unifi-api.mjs host.mjs trends.mjs crowdsec.mjs autoblock.mjs ./
COPY public/ ./public/
ARG BUILD_REVISION=local
ARG APP_VERSION=dev
ENV NODE_ENV=production DATA_DIR=/data GEO_DIR=/geo BUILD_REVISION=$BUILD_REVISION APP_VERSION=$APP_VERSION
USER node
EXPOSE 8080/tcp 5514/udp 2055/udp
CMD ["node", "server.mjs"]
