"""P6-G: policy-controlled external HTTP validation capability (``http_request``).

Server-side, no subprocess, no shell: every request executes ONLY through the
existing SSRF-safe fetcher ``url_policy.fetch_with_policy`` (double DNS
resolution + post-connect re-check, manual redirect re-validation, port
allowlist, bounded size/timeouts). This is NOT curl/wget — those transports
are untouched and the URL still passes the identical SSRF policy in the gate
(``ValueRule("url", safe_kind="url")``).

argv shape (typed, gate-validated):

    http_request [-m GET|POST|HEAD] [--data <k=v&k2=v2>] [--timeout N] <url>

The request still flows through the normal
CommandProposal -> ExecRequest -> exec_gate (NETWORK risk, HITL) -> audit
chain unchanged.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.core.exec_gate import GateDenied

MAX_DATA_BYTES = 2048
MAX_TIMEOUT = 15.0


async def run_http_request(argv: List[str]) -> Dict[str, Any]:
    """Executor entry point (dispatched from exec_gate ``_run_argv``).

    The argv has already passed the gate (typed schemas + SSRF policy on the
    URL positional); this only maps it onto ``fetch_with_policy``. Policy
    failures at runtime (redirect to private host, DNS rebinding, size cap)
    surface as a clean failed result — never a crash, never a bypass.
    """
    method = "GET"
    data: Optional[str] = None
    timeout: Optional[float] = None
    url: Optional[str] = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("-m", "--method") and i + 1 < len(argv):
            method = argv[i + 1].upper()
            i += 2
            continue
        if a == "--data" and i + 1 < len(argv):
            data = argv[i + 1]
            if len(data.encode("utf-8")) > MAX_DATA_BYTES:
                raise GateDenied(f"http_request: --data limited to {MAX_DATA_BYTES} bytes")
            i += 2
            continue
        if a == "--timeout" and i + 1 < len(argv):
            try:
                timeout = min(float(argv[i + 1]), MAX_TIMEOUT)
            except ValueError:
                pass
            i += 2
            continue
        if a.startswith("-"):
            raise GateDenied(f"http_request: unknown flag {a!r}")
        url = a
        i += 1

    if not url:
        raise GateDenied("http_request: missing URL")
    if method not in ("GET", "HEAD", "POST"):
        raise GateDenied("http_request: only GET/HEAD/POST are allowed")
    if data is not None and method not in ("POST",):
        raise GateDenied("http_request: --data requires -m POST")

    from app.core.url_policy import SSRFError, fetch_with_policy
    try:
        result = await fetch_with_policy(
            url, method=method, body=data,
            timeout=timeout if timeout is not None else 15.0,
        )
    except SSRFError as e:
        return {"stdout": "", "stderr": f"http_request: {e}", "returncode": 1}
    except Exception as e:  # transport failure — never crash the mission
        return {"stdout": "", "stderr": f"http_request: request failed: {e}",
                "returncode": 1}

    status = int(result.get("status", 0))
    headers = result.get("headers") or {}
    body = result.get("body") or ""
    stdout = (
        f"[http_request] {method} {url} -> HTTP {status}\n"
        + (f"headers: {headers}\n" if headers else "")
        + body
    )
    return {"stdout": stdout, "stderr": "", "returncode": 0,
            "status_code": status, "url": url}
