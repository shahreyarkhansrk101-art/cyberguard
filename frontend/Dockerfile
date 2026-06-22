FROM node:20-alpine AS deps
WORKDIR /app
COPY package.json ./
RUN npm install --legacy-peer-deps

FROM node:20-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ARG NEXT_PUBLIC_API_URL=http://localhost:8000
ARG NEXT_PUBLIC_WS_URL=ws://localhost:8000
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
ENV NEXT_PUBLIC_WS_URL=$NEXT_PUBLIC_WS_URL
RUN npm run build

FROM node:20-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup -S cyberguard && adduser -S cyberguard -G cyberguard
COPY --from=builder /app/public ./public
COPY --from=builder --chown=cyberguard:cyberguard /app/.next/standalone ./
COPY --from=builder --chown=cyberguard:cyberguard /app/.next/static ./.next/static
USER cyberguard
EXPOSE 3000
CMD ["node", "server.js"]
