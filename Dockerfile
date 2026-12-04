FROM node:22-alpine AS builder
WORKDIR /build
COPY package.json package-lock.json ./
COPY packages/x402-safe-fetch/ ./packages/x402-safe-fetch/
RUN npm ci --ignore-scripts && npm run build:sdk

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
ENV FOUNDRY_WAL_PATH=off
COPY --from=builder /build/packages/x402-safe-fetch/package.json ./package.json
COPY --from=builder /build/packages/x402-safe-fetch/LICENSE ./LICENSE
COPY --from=builder /build/packages/x402-safe-fetch/README.md ./README.md
COPY --from=builder /build/packages/x402-safe-fetch/dist/ ./dist/
COPY --from=builder /build/node_modules/@noble/ ./node_modules/@noble/
USER node
ENTRYPOINT ["node", "/app/dist/cli.js", "mcp"]
