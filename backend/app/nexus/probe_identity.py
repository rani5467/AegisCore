"""Stage 3: canonical probe identity (reasoning study §12/§26).

One authoritative structural cell function used by adaptive suppression,
probe dedup and coverage accounting:

    METHOD + host:port + path-base + parameter-name + hypothesis-class

Values, fragments and trailing slashes are deliberately NOT part of the
identity: /products?id=a and /products?id=b are the same probe FAMILY,
while a different parameter name or a different hypothesis class is a
DIFFERENT cell. This is the single novelty definition the planner uses.
"""
from __future__ import annotations

from urllib.parse import urlsplit, parse_qs


def _normalize_base(url: str) -> tuple:
    s = urlsplit(url or "")
    host = s.netloc.lower()
    path = s.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    names = sorted(parse_qs(s.query, keep_blank_values=True).keys()) \
        if s.query else []
    return host, path, (names[0] if names else "")


def structural_cell(url: str, method: str = "",
                    hypothesis_class: str = "") -> str:
    """Canonical probe-family identity for one HTTP request."""
    host, path, param = _normalize_base(url)
    return (f"{(method or 'GET').upper()} {host}{path}"
            f"{'?' + param if param else ''}"
            f"{'|' + hypothesis_class if hypothesis_class else ''}")


def structural_cell_argv(argv, hypothesis_class: str = "") -> str:
    """Structural cell for an executed command (local_http_fetch argv).
    Non-http commands collapse to their tool token so non-URL tools keep a
    stable suppression bucket."""
    argv = list(argv or [])
    tool = argv[0] if argv else ""
    url = next((a for a in argv[1:] if isinstance(a, str)
                and a.startswith("http")), "")
    if not url:
        return f"{tool}|{hypothesis_class}" if hypothesis_class else tool
    method = ""
    for i, a in enumerate(argv):
        if a in ("-m", "--method") and i + 1 < len(argv):
            method = str(argv[i + 1]).upper()
            break
    return structural_cell(url, method or "GET", hypothesis_class)
