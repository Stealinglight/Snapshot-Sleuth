# Evidence Miner Tool Container
# Extends forensics-base with artifact extraction capabilities

# Registry builds must pass the pushed base image; a bare name resolves to Docker Hub
ARG BASE_IMAGE=forensics-base:latest
FROM ${BASE_IMAGE}

LABEL maintainer="Snapshot-Sleuth Team"
LABEL description="Evidence Miner forensic artifact extraction container"

# Install additional tools for artifact extraction
RUN apt-get update && apt-get install -y --no-install-recommends \
    # For parsing login records
    util-linux \
    # For Windows event log parsing (if needed)
    libevt1 \
    libevtx1 \
    # Additional filesystem tools
    attr \
    acl \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get clean

# Install Python dependencies
COPY requirements.txt /tmp/evidence-miner-requirements.txt
RUN pip install --no-cache-dir --no-deps -r /tmp/evidence-miner-requirements.txt && pip check

# Copy tool implementation
COPY tools/ /app/tools/

# Set tool name
ENV TOOL_NAME="evidence-miner"

# Default command (uses base entrypoint)
CMD ["python", "/app/entrypoint.py"]
