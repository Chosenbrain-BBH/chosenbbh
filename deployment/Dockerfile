# Build context must be a verified, extracted backend source release.
# Supply an owner-reviewed Python slim image pinned by digest, not a moving tag.
ARG BASE_IMAGE=python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Evolution staging reads original Git objects through /usr/bin/git.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements-backend.txt requirements-go-research.txt ./
RUN python -m pip install --no-cache-dir --upgrade pip==26.2.1 \
    && python -m pip install --no-cache-dir -r requirements-backend.txt -r requirements-go-research.txt
COPY chosenbbh ./chosenbbh
USER 10001:10001
CMD ["python", "-m", "uvicorn", "chosenbbh.server:create_configured_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
