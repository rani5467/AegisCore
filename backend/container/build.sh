#!/bin/bash
# Build the HexStrike container runner image
set -e
cd "$(dirname "$0")/.."
docker build -t hexstrike-runner -f container/Dockerfile.runner .
echo "Image hexstrike-runner built successfully"
