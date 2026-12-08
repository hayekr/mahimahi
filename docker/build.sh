#!/usr/bin/env bash

# Build the Docker image mahimahi-qldl

set -euo pipefail
cd "$(dirname "$0")/.."

docker build -t mahimahi-qldl -f docker/Dockerfile --platform linux/amd64 .
