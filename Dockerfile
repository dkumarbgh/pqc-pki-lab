# Reproducible lab environment: Ubuntu 26.04 LTS with its stock OpenSSL 3.5.x,
# Python 3 (inventory) and OpenJDK 25 (Java interop tests in step 6).
# Same base image as the CI workflow (.github/workflows/lab.yml).
FROM ubuntu:26.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssl ca-certificates python3 openjdk-25-jdk-headless \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY configs/ ./configs/
COPY scripts/ ./scripts/
RUN chmod +x scripts/*.sh

# Default: run every lab check (step 5 is skipped unless hybrid-provider is built).
CMD ["./scripts/run-all.sh"]
