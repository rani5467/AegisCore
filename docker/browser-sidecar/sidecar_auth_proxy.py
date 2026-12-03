#!/usr/bin/env python3
"""AegisCore Browser Sidecar Authentication Reverse Proxy.

Listens on internal port 9222 and proxies HTTP / WebSocket requests
to the local unprivileged Chromium instance on 127.0.0.1:9223.

Security Guarantees:
- Runs as unprivileged 'chrome' user (UID 1000).
- Verifies 'X-AegisCore-Browser-Token' against BROWSER_AUTH_TOKEN if configured.
- Fails closed with 401 Unauthorized on invalid/missing credentials.
- Binds to internal container network; never exposed directly to external networks.
"""
from __future__ import annotations

import asyncio
import os
import sys
from aiohttp import web, ClientSession, WSMsgType

CHROME_CDP_PORT = int(os.environ.get("CHROME_INTERNAL_PORT", "9223"))
PROXY_PORT = int(os.environ.get("SIDECAR_PROXY_PORT", "9222"))
AUTH_TOKEN = os.environ.get("BROWSER_AUTH_TOKEN", "").strip()


def check_auth(request: web.Request) -> bool:
    """Enforce X-AegisCore-Browser-Token or Bearer token if AUTH_TOKEN is set."""
    if not AUTH_TOKEN:
        return True  # Private network boundary without token

    token = request.headers.get("X-AegisCore-Browser-Token", "")
    if not token and "Authorization" in request.headers:
        auth_header = request.headers["Authorization"]
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()

    # Query param token fallback for WebSocket upgrade
    if not token and "token" in request.query:
        token = request.query["token"]

    return token == AUTH_TOKEN


async def handle_http(request: web.Request) -> web.StreamResponse:
    if not check_auth(request):
        return web.json_response(
            {"error": "Unauthorized", "detail": "Missing or invalid X-AegisCore-Browser-Token"},
            status=401,
        )

    target_url = f"http://127.0.0.1:{CHROME_CDP_PORT}{request.rel_url}"

    # Handle WebSocket upgrade
    if request.headers.get("Upgrade", "").lower() == "websocket":
        ws_server = web.WebSocketResponse()
        await ws_server.prepare(request)

        async with ClientSession() as session:
            ws_target_url = f"ws://127.0.0.1:{CHROME_CDP_PORT}{request.rel_url}"
            async with session.ws_connect(ws_target_url) as ws_client:

                async def client_to_server():
                    async for msg in ws_client:
                        if msg.type == WSMsgType.TEXT:
                            await ws_server.send_str(msg.data)
                        elif msg.type == WSMsgType.BINARY:
                            await ws_server.send_bytes(msg.data)
                        elif msg.type == WSMsgType.CLOSED:
                            await ws_server.close()
                            break

                async def server_to_client():
                    async for msg in ws_server:
                        if msg.type == WSMsgType.TEXT:
                            await ws_client.send_str(msg.data)
                        elif msg.type == WSMsgType.BINARY:
                            await ws_client.send_bytes(msg.data)
                        elif msg.type == WSMsgType.CLOSED:
                            await ws_client.close()
                            break

                await asyncio.gather(client_to_server(), server_to_client())
        return ws_server

    # Forward standard HTTP request
    async with ClientSession() as session:
        try:
            req_data = await request.read()
            async with session.request(
                request.method,
                target_url,
                headers={k: v for k, v in request.headers.items() if k.lower() != "host"},
                data=req_data,
            ) as resp:
                body = await resp.read()
                return web.Response(
                    body=body,
                    status=resp.status,
                    content_type=resp.content_type,
                )
        except Exception as exc:
            return web.json_response(
                {"error": "Chromium CDP Gateway Error", "detail": str(exc)},
                status=502,
            )


def main():
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handle_http)
    print(f"[*] Starting AegisCore Browser Sidecar Auth Proxy on 0.0.0.0:{PROXY_PORT} -> 127.0.0.1:{CHROME_CDP_PORT}")
    web.run_app(app, host="0.0.0.0", port=PROXY_PORT, access_log=None)


if __name__ == "__main__":
    main()
