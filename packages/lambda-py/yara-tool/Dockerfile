# YARA Tool Container
# Extends forensics-base with YARA scanning capabilities

# Registry builds must pass the pushed base image; a bare name resolves to Docker Hub
ARG BASE_IMAGE=forensics-base:latest
FROM ${BASE_IMAGE}

LABEL maintainer="Snapshot-Sleuth Team"
LABEL description="YARA rule-based malware detection container"

# Install Python YARA bindings. The wheel contains its own copy of libyara.
COPY requirements.txt /tmp/yara-requirements.txt
RUN pip install --no-cache-dir --no-deps -r /tmp/yara-requirements.txt && pip check

# Copy tool implementation
COPY tools/ /app/tools/

# Create rules cache directory
RUN mkdir -p /app/rules && chmod 755 /app/rules

# Set tool name
ENV TOOL_NAME="yara"

# Default command (uses base entrypoint)
CMD ["python", "/app/entrypoint.py"]
