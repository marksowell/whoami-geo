FROM node:20-alpine

WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8080

# Install deps
COPY package.json ./
RUN npm install --omit=dev

# App code
COPY server.js ./server.js
COPY public ./public

EXPOSE 8080
CMD ["node", "server.js"]