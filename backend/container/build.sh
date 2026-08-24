#!/bin/bash
# Build the AegisCore container runner image
set -e
cd "$(dirname "$0")/.."
docker build -t aegiscore-runner -f container/Dockerfile.runner .
echo "Image aegiscore-runner built successfully"
