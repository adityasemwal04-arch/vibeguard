FROM node:22-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8095
ENV ALLOW_LOCAL_SCAN=false

# Run as unprivileged user for safer public container hosting.
USER node

EXPOSE 8095
CMD ["node", "src/web.js"]
