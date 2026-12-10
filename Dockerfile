# warp.green attestations API (FastAPI on uvicorn, port 8002).
#
# Needs chia + chia_rs, so it builds on the CLI image (chia-dev-tools installed).
# main.py reads config.json and data.db from the working directory.
# Pinned to the multi-arch (amd64 + arm64) CLI image built by warpdotgreen/cli#29,
# so this image does not depend on (or change with) cli:master, which validators use.
ARG CLI_IMAGE=ghcr.io/warpdotgreen/cli@sha256:12663bf4b6d10c1321100842e3b4049c1779341ecbbcf326626f24eb04684c1e
FROM ${CLI_IMAGE}

COPY requirements.txt /srv/attestations-api/requirements.txt
RUN pip install --no-cache-dir -r /srv/attestations-api/requirements.txt

COPY . /srv/attestations-api
RUN useradd --uid 10001 --create-home warp \
 && mkdir -p /data && chown warp:warp /data

# data.db lives in the working directory (mount a volume at /data).
WORKDIR /data
USER 10001

# ATTESTATIONS_CONFIG (validator list) is copied to /data/config.json on start.
# RPC: CHIA_RPC_URL (e.g. https://api.coinset.org/).
ENV ATTESTATIONS_CONFIG=/srv/attestations-api/config.json \
    PYTHONUNBUFFERED=1

EXPOSE 8002
ENTRYPOINT ["/bin/sh", "-c", "cp \"$ATTESTATIONS_CONFIG\" ./config.json && exec \"$@\"", "--"]
CMD ["uvicorn", "--app-dir", "/srv/attestations-api", "main:app", "--host", "0.0.0.0", "--port", "8002"]
