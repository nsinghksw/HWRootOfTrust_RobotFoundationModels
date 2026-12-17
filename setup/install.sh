#!/usr/bin/env bash
# System tools and Python environment for the measurements.  Ubuntu 24.04, run as root.
set -euo pipefail
PREFIX=${HWROT_PREFIX:-/opt/hwrot}
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y fsverity cryptsetup-bin swtpm swtpm-tools tpm2-tools \
    libssl-dev build-essential python3-venv curl
python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -r "$(dirname "$0")/../requirements.txt"
gcc -O2 -o "$(dirname "$0")/../bench/blockverify" "$(dirname "$0")/../bench/blockverify.c" -lcrypto
