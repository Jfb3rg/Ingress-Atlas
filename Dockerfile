FROM node:24-bookworm-slim
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --ignore-scripts --no-audit --no-fund \
    && mkdir -p /data \
    && chown node:node /data
COPY server.mjs unifi.mjs ./
COPY public/ ./public/
ENV NODE_ENV=production DATA_DIR=/data GEO_DIR=/geo
USER node
EXPOSE 8080/tcp 5514/udp
CMD ["node", "server.mjs"]
