# Scanner image: Python scanner + Trivy binary. Used by Jenkins and for local scans.
FROM python:3.12-slim

ARG TRIVY_VERSION=0.76.2
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && cd /tmp \
 && curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
 && curl -fsSLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" \
 && grep " trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c - \
 && tar -xzf "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -C /usr/local/bin trivy \
 && rm -rf /tmp/* /var/lib/apt/lists/* \
 && trivy --version

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY scanner scanner
COPY config config

# Trivy keeps its vulnerability DB here; mount a volume to avoid downloading it every run
ENV TRIVY_CACHE_DIR=/cache
VOLUME ["/cache", "/app/reports", "/app/data"]
ENTRYPOINT ["python", "-m", "scanner"]
CMD ["--help"]
