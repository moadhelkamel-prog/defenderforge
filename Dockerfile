FROM python:3.12-slim

RUN useradd --create-home --uid 10001 defenderforge
WORKDIR /app
COPY defenderforge/ ./defenderforge/
COPY examples/ ./examples/
USER defenderforge
EXPOSE 8080
CMD ["python", "-m", "defenderforge", "demo", "--memory", "--serve", "--host", "0.0.0.0", "--port", "8080"]
