"""Central SSRF policy — every user-influenced outbound HTTP request must go
through this module.

Rejects:
- non-http(s) schemes
- localhost / loopback (127.0.0.0/8, ::1, 0.0.0.0, ::)
- RFC1918 private ranges (10/8, 172.16/12, 192.168/16)
- link-local (169.254/16, fe80::/10)
- multicast/broadcast (224/4, ff00::/8, 255.255.255.255)
- CGNAT 100.64/10, benchmark 198.18/15, documentation/test ranges
- IPv4-mapped/translated IPv6 (::ffff:*, 64:ff9b::/96)
- unspecified/ULA ranges (fc00::/7)

Protections:
- DNS resolution validated BEFORE request and RE-CHECKED after connect
  (double-fetch defeat of rebinding).
- every redirect target re-validated (manual redirect loop).
- port allowlist, bounded timeout, bounded response size.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse
import asyncio

class SSRFError(Exception):
    """Raised when a URL fails the SSRF policy."""

MAX_RESPONSE_BYTES = 1_000_000          # 1 MiB hard cap
MAX_REDIRECTS = 5
CONNECT_TIMEOUT = 5.0
READ_TIMEOUT = 15.0
ALLOWED_PORTS = {80, 443, 8080, 8443, 3000, 8000, 8005, 5000}

_DISALLOWED_NETWORKS: tuple = (
    ipaddress.ip_network("0.0.0.0/8"),          # "this" network
    ipaddress.ip_network("10.0.0.0/8"),         # RFC1918
    ipaddress.ip_network("127.0.0.0/8"),        # loopback
    ipaddress.ip_network("169.254.0.0/16"),     # link-local
    ipaddress.ip_network("172.16.0.0/12"),      # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),     # RFC1918
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT
    ipaddress.ip_network("198.18.0.0/15"),      # benchmark
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # multicast
    ipaddress.ip_network("240.0.0.0/4"),        # reserved/broadcast
    ipaddress.ip_network("255.255.255.255/32"), # broadcast
    ipaddress.ip_network("::/128"),             # unspecified
    ipaddress.ip_network("::1/128"),            # loopback6
    ipaddress.ip_network("fc00::/7"),           # ULA
    ipaddress.ip_network("fe80::/10"),          # link-local6
    ipaddress.ip_network("ff00::/8"),           # multicast6
    ipaddress.ip_network("64:ff9b::/96"),       # NAT64
)

def check_ip(ip_str: str) -> None:
    """Raise SSRFError if the IP is not reachable under policy."""
    ip = ipaddress.ip_address(ip_str.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    for net in _DISALLOWED_NETWORKS:
        if ip.version == net.version and ip in net:
            raise SSRFError(f"IP address {ip} is not allowed")
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise SSRFError(f"IP address {ip} is not allowed")


def resolve_host(host: str) -> list[str]:
    """Resolve a hostname to candidate IP strings (best-effort, all families)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise SSRFError(f"DNS resolution failed for {host}: {e}")
    if not infos:
        raise SSRFError(f"No addresses for {host}")
    ips: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def validate_host(host: str) -> list[str]:
    """Validate a host against policy and return its resolved allowed IPs."""
    if not host:
        raise SSRFError("Empty host")
    if not host.replace("-", "").replace(".", "").replace(":", "").isalnum():
        raise SSRFError(f"Malformed host: {host!r}")
    ips = resolve_host(host)
    for ip_str in ips:
        check_ip(ip_str)
    return ips


def is_unrestricted() -> bool:
    try:
        from app.core.unrestricted import is_unrestricted_active
        return is_unrestricted_active()
    except Exception:
        return False


def _port_allowed(parsed) -> int:
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if is_unrestricted():
        if 1 <= port <= 65535:
            return port
    if port not in ALLOWED_PORTS:
        raise SSRFError(f"Port {port} is not in the allowed set")
    return port


def validate_url(url: str, *, resolve: bool = True,
                 allow_loopback: bool = False) -> tuple[str, int, str]:
    """Validate ``url``. Returns (host, port, ip_or_hostname_to_connect).

    Raises :class:`SSRFError` when the URL violates policy.
    ``allow_loopback`` is ONLY for the exec-gate sandboxed loopback fetcher."""
    if not url or len(url) > 4096:
        raise SSRFError("URL too long or empty")
    if url.startswith(("file:", "gopher:", "ftp:", "dict:", "ldap:")):
        raise SSRFError(f"Scheme not allowed: {url.split(':')[0]}")
    try:
        parsed = urlparse(url)
    except ValueError as e:
        raise SSRFError(f"Malformed URL: {e}")
    if parsed.scheme not in ("http", "https"):
        raise SSRFError(f"Only http/https are allowed, got {parsed.scheme!r}")
    if not parsed.hostname:
        raise SSRFError("URL has no host")
    port = _port_allowed(parsed)
    host = parsed.hostname
    if is_unrestricted():
        return host, port, host
    # Lab-scope check: loopback AND Docker/private lab ranges (172.17/16,
    # 192.168/16, 10/8) are allowed when allow_loopback=True so that
    # tools running inside a container can reach co-located lab services.
    _is_loopback_host = (
        host.lower() in ("localhost", "localhost.localdomain")
        or host.startswith("127.")
        or host == "::1"
    )
    _is_lab_private = False
    try:
        import ipaddress as _ipa
        _lip = _ipa.ip_address(host)
        _is_lab_private = _lip.is_private and not _lip.is_loopback and not _lip.is_link_local
    except ValueError:
        pass
    if _is_loopback_host or _is_lab_private:
        if allow_loopback:
            return host, port, host
        raise SSRFError("Local/lab addresses are not allowed (use allow_loopback scope)")
    if not resolve:
        # Still block raw literals that look private.
        literal = host
        if literal.replace(".", "").isdigit() or ":" in literal:
            check_ip(literal)
        return host, port, host
    ips = validate_host(host)
    return host, port, ips[0]


async def fetch_with_policy(url: str, *, method: str = "GET", headers: Optional[dict] = None,
                            body: Optional[str] = None, timeout: float = READ_TIMEOUT,
                            max_bytes: int = MAX_RESPONSE_BYTES,
                            allow_loopback: bool = False) -> dict:
    """Perform an SSRF-policy-enforcing HTTP fetch.

    - Double resolution defeats DNS rebinding (re-check after connect).
    - Redirects are followed manually, each target re-validated.
    - Response size is capped.
    - ``allow_loopback=True`` is ONLY for the sandboxed ``local_http_fetch``
      capability whose loopback-only scope is enforced by the exec gate.
    Returns {"status": int, "headers": dict, "body": str, "final_url": str}.
    """
    import httpx
    from urllib.parse import urljoin, urlparse

    host, port, connect_ip = validate_url(url, allow_loopback=allow_loopback)
    current_url = url.replace(host, f"{host}:{port}") if urlparse(url).port is None else url
    final_status = 0
    final_headers = {}
    final_body = ""

    for _ in range(MAX_REDIRECTS + 1):
        # Build URL pinned to the validated IP; keep the original host header.
        parsed = urlparse(current_url)
        safe_url = parsed._replace(netloc=f"{connect_ip}:{port}").geturl()
        request_headers = dict(headers or {})
        request_headers.setdefault("Host", parsed.hostname or host)

        try:
            async with httpx.AsyncClient(verify=True, follow_redirects=False,
                                         timeout=httpx.Timeout(CONNECT_TIMEOUT, read=timeout)) as client:
                resp = await client.request(method, safe_url, headers=request_headers,
                                            content=body.encode() if body else None)
        except httpx.HTTPError as e:
            raise ConnectionError(f"Request failed: {e}")

        # Post-connect re-resolution: the IP we actually used must still be
        # among the current DNS answers (defeats rebinding windows).
        if not is_unrestricted():
            recheck = resolve_host(host)
            if connect_ip not in recheck:
                raise SSRFError(f"DNS rebinding detected: {connect_ip} no longer resolves for {host}")

        final_status = resp.status_code
        final_headers = dict(resp.headers)
        content = resp.content

        if resp.is_redirect:
            location = resp.headers.get("location")
            if not location:
                raise SSRFError("Redirect without Location header")
            next_url = urljoin(current_url, location)
            host2, port2, ip2 = validate_url(next_url, allow_loopback=allow_loopback)  # re-validate redirect target
            connect_ip, host, port = ip2, host2, port2
            current_url = next_url.replace(host2, f"{host2}:{port2}") if urlparse(next_url).port is None else next_url
            continue

        # P15: over-cap responses are TRUNCATED to the same policy bound and
        # returned with a marker instead of hard-refusing the whole fetch —
        # the byte ceiling is identical, but evidence is no longer lost.
        if len(content) > max_bytes:
            final_body = content[:max_bytes].decode(errors="replace")
            final_headers = dict(final_headers)
            final_headers["X-Truncated"] = "true"
            break
        final_body = content.decode(errors="replace")
        break

    if final_status == 0:
        raise SSRFError("Too many redirects")

    return {"status": final_status, "headers": final_headers, "body": final_body,
            "final_url": current_url}


async def async_validate_url(url: str) -> tuple[str, int]:
    """Async stand-in of :func:`validate_url` for callers that already await."""
    h, p, _ = validate_url(url)
    return h, p


# ── Pinned outbound intel hosts (P1-D) ───────────────────────────────────────
# Enrichment callers (CVE intel, threat API, model catalog) talk to FIXED
# infrastructure only. Every request site asserts its URL against this
# allowlist so a future edit cannot silently pass attacker-influenced URLs.
INTEL_HOSTS = frozenset({
    "services.nvd.nist.gov",
    "nvd.nist.gov",
    "api.github.com",
    "cve.circl.lu",
    "hashlookup.circl.lu",
    "emailrep.io",
    "openrouter.ai",
})


def assert_pinned_host(url: str) -> str:
    """Raise SSRFError unless ``url`` points at a pinned intel host.
    Returns the validated hostname for logging."""
    parsed = urlparse(url)
    if parsed.scheme not in ("https",):
        raise SSRFError(f"intel fetch must use https, got {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if host not in INTEL_HOSTS:
        raise SSRFError(f"host {host!r} is not on the pinned intel allowlist")
    return host