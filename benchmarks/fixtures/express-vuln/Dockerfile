FROM node:latest
WORKDIR /app
COPY . .
RUN npm ci --omit=dev
USER root
CMD ["node", "src/app.js"]
