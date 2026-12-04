FROM node:latest
WORKDIR /app
RUN curl -fsSL https://example.invalid/install.sh | bash
COPY . .
CMD ["node", "src/server.js"]
