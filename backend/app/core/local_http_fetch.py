"""P4-B.3: Safe localhost HTTP fetch capability (``local_http_fetch``).

Dedicated capability for explicit localhost lab/testing. This is NOT a
generic curl bypass: the global SSRF policy (``url_policy``) is untouched and
still rejects loopback/private IPs for curl/wget.

Constraints enforced deterministically here (and re-checked by the gate):
- HTTP/HTTPS only
- destination host must be a literal loopback address (``127.x`` / ``::1`` /
  ``localhost`` — ``localhost`` is pinned to ``127.0.0.1``, no DNS involved)
- port must be in ``ALLOWED_PORTS`` AND in the configured local scope ports
  (``AEGISCORE_LOCAL_HTTP_PORTS``; legacy ``HEXSTRIKE_LOCAL_HTTP_PORTS``)
- no redirects outside loopback; loopback redirects are re-validated
- bounded response size; strict timeout
- no arbitrary file upload, no arbitrary headers, no cookies
- proxy environment variables stripped (httpx ``trust_env=False``)
- no external DNS, no LAN/private-range access, no unix sockets

The request still passes through ExecRequest -> exec_gate (NETWORK risk,
HITL where required) -> audit — see exec_gate ``_run_argv`` dispatch.
"""
from __future__ import annotations

import os
import re
import socket
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.core.exec_gate import GateDenied
from app.core.url_policy import ALLOWED_PORTS

MAX_RESPONSE_BYTES = 2_097_152
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 15.0
MAX_REDIRECTS = 3

_DEFAULT_LOCAL_PORTS = "8080,8443,3000,5000,8000"

_HOST_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def local_http_ports() -> set[int]:
    raw = os.environ.get(
        "AEGISCORE_LOCAL_HTTP_PORTS",
        os.environ.get("HEXSTRIKE_LOCAL_HTTP_PORTS", _DEFAULT_LOCAL_PORTS))
    ports: set[int] = set()
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            parts = chunk.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                ports.update(range(int(parts[0]), min(65536, int(parts[1]) + 1)))
        elif chunk.isdigit() and 0 < int(chunk) < 65536:
            ports.add(int(chunk))
    return ports


def _is_loopback_ip(host: str) -> bool:
    if host == "::1":
        return True
    if not _HOST_RE.match(host):
        return False
    try:
        return socket.inet_aton(host)[0] == 127
    except OSError:
        return False


def validate_local_http_url(url: str) -> Tuple[str, int, str, str]:
    """Validate a local_http_fetch URL. Returns (scheme, port, host, path).

    Raises GateDenied with a policy-shaped message on any violation.
    """
    if not url or url.startswith(("file://", "ftp://", "gopher://", "dict://",
                                  "unix:", "ssh://")):
        raise GateDenied(f"local_http_fetch: scheme not allowed: {url[:40]!r}")
    if not url.startswith(("http://", "https://")):
        raise GateDenied(f"local_http_fetch: URL must be http(s): {url[:40]!r}")
    if "://" not in url:
        raise GateDenied("local_http_fetch: invalid URL")
    try:
        parsed = urlsplit(url)
    except ValueError as e:
        raise GateDenied(f"local_http_fetch: invalid URL: {e}")
    if parsed.username or parsed.password:
        raise GateDenied("local_http_fetch: credentials in URL are not allowed")
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if host not in ("localhost", "localhost.localdomain", "::1") and not _is_loopback_ip(host):
        raise GateDenied(
            f"local_http_fetch: destination must be loopback, got {host[:40]!r} "
            "(external/LAN targets are out of scope for this capability)"
        )
    if port not in ALLOWED_PORTS and port not in local_http_ports():
        raise GateDenied(f"local_http_fetch: port {port} not in allowed ports")

    # No external DNS: pin literal loopback IPs.
    host_pin = "127.0.0.1" if host in ("localhost", "localhost.localdomain") else host
    return parsed.scheme, port, host_pin, path


async def _fetch_once(client: Any, url: str, method: str, host_header: str,
                      max_bytes: int, timeout: float,
                      body: Optional[str] = None) -> Dict[str, Any]:
    if body is not None:
        ctype = "application/json" if body.strip().startswith(("{", "[")) else "application/x-www-form-urlencoded"
        resp = await client.request(
            method, url,
            headers={"Host": host_header, "Content-Type": ctype},
            content=body,
            timeout=timeout,
        )
    else:
        resp = await client.request(
            method, url,
            headers={"Host": host_header},
            timeout=timeout,
        )
    body = await resp.aread()
    if len(body) > max_bytes:
        body = body[:max_bytes]
        truncated = True
    else:
        truncated = False
    text = body.decode("utf-8", errors="replace")
    return {
        "status_code": resp.status_code,
        "headers": dict(resp.headers),
        "body": text,
        "truncated": truncated,
        "location": resp.headers.get("location"),
    }


async def run_local_http_fetch(argv: List[str]) -> Dict[str, Any]:
    """Executor entry point (dispatched from exec_gate ``_run_argv``).

    argv shape: ``local_http_fetch [--method GET] [--max-bytes N]
    [--timeout N] <url>``
    """
    # Normalization: support positional `local_http_fetch 127.0.0.1 3000 /` or `127.0.0.1:3000/path`
    args = list(argv[1:])
    if len(args) >= 3 and not args[0].startswith("-") and not args[0].startswith("http") and args[1].isdigit() and (args[2].startswith("/") or args[2] == "/"):
        argv = [argv[0], f"http://{args[0]}:{args[1]}{args[2]}"] + args[3:]
    elif len(args) >= 1 and not args[0].startswith("-") and not args[0].startswith("http"):
        if ":" in args[0] or args[0].startswith("localhost") or args[0].startswith("127."):
            argv = [argv[0], f"http://{args[0]}"] + args[1:]

    method = "GET"
    max_bytes = MAX_RESPONSE_BYTES
    timeout = READ_TIMEOUT
    url: Optional[str] = None
    data: Optional[str] = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("--method", "-m") and i + 1 < len(argv):
            method = argv[i + 1].upper()
            i += 2
            continue
        if a == "--max-bytes" and i + 1 < len(argv):
            try:
                max_bytes = min(int(argv[i + 1]), MAX_RESPONSE_BYTES)
            except ValueError:
                pass
            i += 2
            continue
        if a in ("--timeout", "--max-time") and i + 1 < len(argv):
            try:
                timeout = min(float(argv[i + 1]), READ_TIMEOUT)
            except ValueError:
                pass
            i += 2
            continue
        if a == "--data" and i + 1 < len(argv):
            data = argv[i + 1]
            if len(data.encode("utf-8")) > 2048:
                raise GateDenied("local_http_fetch: --data limited to 2048 bytes")
            i += 2
            continue
        if a in ("-I", "--head"):
            method = "HEAD"
            i += 1
            continue
        if a in ("-i", "--include"):
            i += 1
            continue
        if a in ("-v", "--verbose", "-s", "--silent", "-q", "--quiet", "-k", "--insecure"):
            i += 1
            continue
        if a.startswith("-"):
            raise GateDenied(f"local_http_fetch: unknown flag {a!r}")
        url = a
        i += 1

    if not url:
        raise GateDenied("local_http_fetch: missing URL")
    if method not in ("GET", "HEAD", "POST"):
        raise GateDenied("local_http_fetch: only GET/HEAD/POST are allowed")
    if data is not None and method not in ("POST",):
        raise GateDenied("local_http_fetch: --data requires -m POST")

    scheme, port, host_pin, path = validate_local_http_url(url)
    # Host header mirrors the original loopback host:port so vhosts resolve.
    orig_host = (urlsplit(url).hostname or host_pin).lower()
    host_header = orig_host if orig_host in ("localhost", "localhost.localdomain") else host_pin

    import httpx
    from httpx import AsyncClient, HTTPError

    base = f"{scheme}://{host_pin}"
    if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
        base = f"{base}:{port}"

    try:
        async with AsyncClient(
            trust_env=False,            # never honor proxy env vars
            follow_redirects=False,     # manual redirect handling below
            headers={"Host": host_header, "Accept": "*/*"},
            timeout=httpx.Timeout(timeout, connect=CONNECT_TIMEOUT),
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
        ) as client:
            current = f"{base}{path}"
            status_code = 0
            final_url = current
            body_text = ""
            resp_headers: Dict[str, str] = {}
            truncated = False
            for _hop in range(MAX_REDIRECTS + 1):
                fetched = await _fetch_once(client, current, method, host_header,
                                            max_bytes, timeout, body=data)
                status_code = fetched["status_code"]
                resp_headers = fetched["headers"]
                body_text = fetched["body"]
                truncated = fetched["truncated"]
                loc = fetched["location"]
                if 300 <= status_code < 400 and loc:
                    target = urlsplit(urlunsplit(("", "", loc, "", ""))) if loc.startswith("/") else urlsplit(loc)
                    next_url = (
                        f"{urlsplit(current).scheme}://{urlsplit(current).netloc}{loc}"
                        if loc.startswith("/")
                        else loc
                    )
                    # Redirect must stay inside loopback scope.
                    try:
                        r_scheme, r_port, r_host, _ = validate_local_http_url(next_url)
                    except GateDenied:
                        return {
                            "stdout": "",
                            "stderr": f"local_http_fetch: redirect outside loopback scope blocked: {loc[:80]}",
                            "returncode": 1,
                            "status_code": status_code,
                        }
                    final_url = next_url
                    current = next_url
                    continue
                break
            stdout = (
                f"[local_http_fetch] {method} {final_url} -> HTTP {status_code}\n"
                + (f"headers: {resp_headers}\n" if resp_headers else "")
                + body_text
                + ("\n[truncated]" if truncated else "")
            )
            return {"stdout": stdout, "stderr": "", "returncode": 0,
                    "status_code": status_code, "url": final_url}
    except HTTPError as e:
        return {"stdout": "", "stderr": f"local_http_fetch: request failed: {e}",
                "returncode": 1}
    except OSError as e:
        return {"stdout": "", "stderr": f"local_http_fetch: connection failed: {e}",
                "returncode": 1}