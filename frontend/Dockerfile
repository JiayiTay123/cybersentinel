# CyberSentinel dashboard image.
#
# Build stage: install the locked dependencies and produce the static bundle.
# Runtime stage: an unprivileged nginx serves the bundle and proxies /api/ to
# the API container, so the browser only ever talks to one origin.

FROM node:lts-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
