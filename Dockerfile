# gh-minter image. Pin is the image digest published by CI, not a tag.
# Base: python:3.13-slim-bookworm, digest verified on Docker Hub 2026-12-02.
# One image, two roles (r2/P1): `serve` (keyed, never execs git) and `unpack` (unkeyed, the only process that
# runs git). Both containers use the same digest; the key is mounted only into the `serve` container.
# Rebuild cadence: monthly (publish.yml schedule) and after any Debian git security advisory (push to main).
# Do not copy deploy-time config, keys, bearer material, or ids into the image.
FROM python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY ghminter /app/ghminter
RUN find /app/ghminter -type f ! -name '*.pyc' | LC_ALL=C sort | xargs sha256sum > /app/SHA256SUMS.code \
    && chmod 0444 /app/SHA256SUMS.code
USER 65532:65532
ENTRYPOINT ["python", "-m", "ghminter"]
