# Digest-pinned (verified against registry-1.docker.io manifest HEAD for
# python:3.12-slim on 2026-12-27). Dependabot (docker ecosystem) proposes
# base-image digest updates weekly; review before merging.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --uid 10001 defenderforge
WORKDIR /app
COPY defenderforge/ ./defenderforge/
COPY examples/ ./examples/
USER defenderforge
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=4)"]
CMD ["python", "-m", "defenderforge", "demo", "--memory", "--serve", "--host", "0.0.0.0", "--port", "8080"]
