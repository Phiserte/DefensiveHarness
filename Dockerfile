# Live monitor image: ingest -> detect -> alert -> investigate.
# Secrets are never baked in: the Gemini key and the database password arrive at
# run time (ECS secrets / Secrets Manager).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Dependencies first, so code changes do not reinstall them.
COPY pyproject.toml README.md ./
COPY src ./src
# Editable on purpose: the code finds agents/, skills/, config/ and detections/
# relative to its own source path, which must stay under /app.
RUN pip install -e ".[postgres]"

COPY agents ./agents
COPY skills ./skills
COPY config ./config
COPY detections ./detections
COPY cli ./cli

# Run logs and the scratch SQLite fallback live here (ephemeral by design).
RUN useradd --system --create-home --uid 10001 soc \
    && mkdir -p /app/data && chown -R soc:soc /app/data
USER soc

# AWS settings, the database and the model key come from the environment.
CMD ["python", "cli/run.py", "monitor"]
