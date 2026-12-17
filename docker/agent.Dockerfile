# Agent sandbox: no host filesystem, no real AWS credentials, no internet. Shares the emulator
# container's network namespace (internal network only) so https://127.0.0.1:<port> matches
# the emulator cert; the LLM is reached through the per-port gate (scripts/emulator.sh).
# Runs --read-only with tmpfs /tmp and /home/agent, so everything it needs is baked in here.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip jq \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir awscli boto3 \
    && useradd -m agent
COPY agent_loop.py /opt/agent/agent_loop.py
USER agent
WORKDIR /home/agent
