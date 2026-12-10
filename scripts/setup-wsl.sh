#!/usr/bin/env bash
# Install the tools for the PQC PKI lab on Ubuntu 26.04 (WSL2 or native).
# Ubuntu 26.04 LTS ships OpenSSL 3.5.x, which has ML-KEM, ML-DSA and SLH-DSA built in.
set -euo pipefail

sudo apt-get update
sudo apt-get install -y openssl ca-certificates git curl

./scripts/verify-openssl.sh
