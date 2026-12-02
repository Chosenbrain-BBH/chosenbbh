# Build context must be a verified, extracted backend source release.
# Supply an owner-reviewed Python slim image pinned by digest, not a moving tag.
ARG BASE_IMAGE=python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
FROM ${BASE_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Evolution staging reads original Git objects through /usr/bin/git.
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' \
        /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# requirements-production.lock contains every direct and transitive runtime
# dependency with reviewed artifact hashes. The human-maintained requirement
# files are lock inputs only and are never installed in production.
COPY requirements-production.lock ./
RUN python -m pip install --no-cache-dir --require-hashes \
    -r requirements-production.lock
COPY chosenbbh ./chosenbbh
RUN chmod -R a=rX /app/chosenbbh
USER 10001:10001
CMD ["python", "-m", "uvicorn", "chosenbbh.server:create_configured_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
