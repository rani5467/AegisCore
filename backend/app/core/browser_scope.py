"""P0-6 / P1-F: shared browser navigation scope policy.

ONE module owns "may this browser navigate here?" for every browser surface
(the gate-typed ``browser_observe`` CDP driver AND the MCP-exposed playwright
``BrowserInstance``). Previously BrowserInstance navigations bypassed all
policy — a metadata-IP fetch or arbitrary-JS execution was one MCP call away.

Rules (identical to ObserveBrowser):
- scheme must be http/https
- full SSRF shape validation with loopback allowed ONLY because mission
  targets are routinely loopback (validate_url(allow_loopback=True))
- host must equal the pinned origin's host; when both URLs carry explicit
  ports they must match
- the FIRST gated navigation pins the origin; later navigations cannot leave
"""
from __future__ import annotations

from urllib.parse import urlsplit


class ScopeViolation(Exception):
    """Raised when a navigation/JS context leaves the pinned origin."""


def _host_port(url: str) -> tuple[str, int | None]:
    p = urlsplit(url)
    return (p.hostname or "").lower().rstrip("."), p.port


def validate_navigation(url: str, pinned_origin: str | None = None) -> tuple[str, int]:
    """Validate ``url`` against SSRF policy and the pinned origin.

    Returns (host, port). Raises :class:`ScopeViolation`.
    When ``pinned_origin`` is None the navigation itself pins the origin.
    """
    from app.core.url_policy import validate_url, SSRFError
    if not url or not url.startswith(("http://", "https://")):
        raise ScopeViolation(f"only http(s) URLs may be navigated to: {url[:80]!r}")
    try:
        host, port, _ = validate_url(url, allow_loopback=True)
    except SSRFError as e:
        raise ScopeViolation(f"URL policy: {e}")
    if pinned_origin:
        phost, pport = _host_port(pinned_origin)
        uport = urlsplit(url).port
        if host != phost:
            raise ScopeViolation(
                f"navigation to {host!r} leaves the pinned origin {phost!r}")
        if pport is not None and uport is not None and uport != pport:
            raise ScopeViolation(
                f"navigation port {uport} differs from pinned origin port {pport}")
    return host, urlsplit(url).port or (443 if url.startswith("https") else 80)


def same_origin(a: str, b: str) -> bool:
    """True when two URLs share scheme+host+explicit-port semantics."""
    pa, pb = urlsplit(a), urlsplit(b)
    if pa.scheme not in ("http", "https") or pb.scheme not in ("http", "https"):
        return False
    ha, hp_ = _host_port(a)
    hb, _ = _host_port(b)
    if ha != hb:
        return False
    if pa.port is not None and pb.port is not None:
        return pa.port == pb.port
    return True


def same_origin_strict(a: str, b: str) -> bool:
    """Strict variant used by the CDP request interceptor: implicit default
    ports are expanded, so http://h:8080 and http://h/ are DIFFERENT."""
    pa, pb = urlsplit(a), urlsplit(b)
    if pa.scheme not in ("http", "https") or pb.scheme not in ("http", "https"):
        return False

    def _eff(u) -> int:
        return u.port or (443 if u.scheme == "https" else 80)

    return _host_port(a)[0] == _host_port(b)[0] and _eff(pa) == _eff(pb)
