# CyberSentinel API image.
#
# Multi-stage: the build stage turns the project and its dependencies into
# wheels; the runtime stage installs only those wheels, so build tools never
# reach the final image. The API runs as an unprivileged user and keeps its
# SQLite database on the /data volume.

FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CYBERSENTINEL_DATABASE_URL=sqlite:////data/cybersentinel.db
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin cybersentinel \
    && mkdir -p /app /data \
    && chown cybersentinel /data
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels
WORKDIR /app
# Synthetic example alerts, so a fresh stack can be demonstrated with
# `docker compose exec api cybersentinel import examples/alerts/...`.
COPY examples ./examples
USER cybersentinel
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
# Listens on all interfaces *inside* the container network only: compose does
# not publish this port; browsers reach the API through the dashboard proxy.
CMD ["cybersentinel", "serve", "--host", "0.0.0.0", "--port", "8000", "--allow-unauthenticated"]
