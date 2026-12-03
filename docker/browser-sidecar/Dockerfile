FROM alpine:3.20

# Install Chromium and unprivileged runtime dependencies
RUN apk add --no-cache \
    chromium \
    harfbuzz \
    nss \
    freetype \
    ttf-freefont \
    curl \
    netcat-openbsd \
    python3 \
    py3-pip \
    py3-aiohttp

# Create unprivileged chrome user with explicit UID/GID (1000)
RUN addgroup -g 1000 chrome && \
    adduser -D -u 1000 -G chrome -s /bin/sh chrome && \
    mkdir -p /home/chrome/profile && \
    chown -R chrome:chrome /home/chrome

COPY sidecar_auth_proxy.py /sidecar_auth_proxy.py
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

USER chrome
WORKDIR /home/chrome

# Internal CDP gateway port (bound only inside internal docker network)
EXPOSE 9222

HEALTHCHECK --interval=5s --timeout=3s --retries=3 \
    CMD curl -f http://127.0.0.1:9222/json/version || exit 1

ENTRYPOINT ["/entrypoint.sh"]
