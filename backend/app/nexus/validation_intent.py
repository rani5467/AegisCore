"""P6-E: generic validation-intent layer (deterministic — no LLM, no execution).

The model may express WHAT to validate (an HTTP request against the mission
target) without choosing the transport. A blocked generic-transport proposal
(``curl``/``wget``) is parsed into a structured :class:`ValidationIntent`;
the platform then resolves that intent to the sanctioned loopback fetcher
(``local_http_fetch``) which continues through the normal
CommandProposal -> ExecRequest -> exec_gate -> RiskClass -> HITL -> executor
-> audit chain unchanged.

Hard rules (security invariants):

* **curl/wget never execute** — the rewrite REPLACES the transport. If the
  intent cannot be resolved, the original proposal keeps its normal gate
  handling and is denied loudly.
* **Scope cannot expand** — an intent is only resolved when its URL origin
  equals the MISSION TARGET origin (host:port). Proposals against other
  loopback services (Target-B, the backend, …) or non-loopback hosts are
  left untouched and stay denied by url_policy.
* **No shell, no interpreters, no arbitrary transports** — only plain
  ``curl``/``wget`` HTTP-request-shaped argv are parsed; anything else
  (bash -c, python3 -c, socat, ncat, …) returns None.

This module is a PLANNING abstraction only. It never calls the executor,
never touches url_policy/SafePath/exec_gate semantics, and adds no tools.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import parse_qsl, urlsplit

# Transports whose *shape* may carry a validation intent. The transport itself
# is never executed — only the parsed HTTP intent is honored, and only via the
# sanctioned loopback fetcher for the mission target.
_HTTP_TRANSPORTS = {"curl", "wget"}

# Flags that do not carry a value (skipped silently in curl argv parsing).
_NO_VALUE_FLAGS = {
    "-s", "--silent", "-S", "--show-error", "-L", "--location", "-k",
    "--insecure", "-v", "--verbose", "-I", "--head", "-i", "--include",
    "-g", "--globoff", "--compressed", "--http1.1", "--http2",
}
_VALUE_FLAGS = {
    "-o", "--output", "-O", "--remote-name",
    "-H", "--header",
    "-u", "--user",
    "-A", "--user-agent",
    "-e", "--referer",
    "-b", "--cookie",
    "-c", "--cookie-jar",
    "-m", "--max-time",
    "--connect-timeout",
    "--retry",
}

_METHOD_FLAGS = {"-X", "--request"}
_DATA_FLAGS = {"-d", "--data", "--data-ascii", "--data-raw", "--data-binary", "--json"}


@dataclass
class ValidationIntent:
    """Structured WHAT-to-validate (never a transport choice)."""

    method: str = "GET"                       # GET | POST (HEAD normalizes to GET)
    url: str = ""                             # http://host:port/path[?query]
    form_parameters: Dict[str, str] = field(default_factory=dict)
    query_parameters: Dict[str, str] = field(default_factory=dict)
    raw_data: Optional[str] = None
    capability_class: str = "HTTP_REQUEST"
    expected_behavior: str = ""
    reason: str = ""
    source: str = "model_proposal"

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "form_parameters": dict(self.form_parameters),
            "query_parameters": dict(self.query_parameters),
            "raw_data": self.raw_data,
            "capability_class": self.capability_class,
            "expected_behavior": self.expected_behavior,
            "reason": self.reason,
            "source": self.source,
        }


def _compact_pair(arg: str) -> Optional[tuple]:
    """Handle compact ``-XPOST`` / ``-ddata`` argv forms."""
    m = re.match(r"^(-X|--request|-d|--data|--data-ascii|--data-raw|--data-binary)=(.+)$", arg)
    if m:
        return m.group(1), m.group(2)
    return None


def parse_http_intent(argv: List[str]) -> Optional[ValidationIntent]:
    """Parse a curl/wget-shaped argv into a ValidationIntent.

    Returns None for anything that is not a plain single-URL HTTP request
    (no URL, multiple URLs, non-HTTP schemes, unknown tools).
    """
    if not argv:
        return None
    tool = (argv[0] or "").strip().lower()
    if tool not in _HTTP_TRANSPORTS:
        return None
    method = "GET"
    data: Optional[str] = None
    url: Optional[str] = None
    urls: List[str] = []
    i = 0  # ``args`` is already argv[1:]; index from 0
    args = argv[1:]
    n = len(args)
    while i < n:
        a = args[i]
        if a in _METHOD_FLAGS:
            if i + 1 < n and not args[i + 1].startswith("-"):
                method = args[i + 1].upper()
                i += 2
                continue
            i += 1
            continue
        if a in _DATA_FLAGS:
            if i + 1 < n:
                data = args[i + 1]
                i += 2
                continue
            i += 1
            continue
        if a == "--data-urlencode":
            if i + 1 < n:
                v = args[i + 1]
                data = v.split("=", 1)[1] if "=" in v else v
                i += 2
                continue
            i += 1
            continue
        if a in _NO_VALUE_FLAGS:
            if a in ("-I", "--head"):
                method = "HEAD"
            i += 1
            continue
        if a in _VALUE_FLAGS:
            i += 2 if i + 1 < n else 1
            continue
        _cp = _compact_pair(a)
        if _cp:
            key, val = _cp
            if key in ("-X", "--request"):
                method = val.upper()
            else:
                data = val
            i += 1
            continue
        if not a.startswith("-") and urlsplit(a).scheme in ("http", "https"):
            urls.append(a)
            i += 1
            continue
        i += 1

    if len(urls) != 1:
        return None
    url = urls[0]
    if method in ("HEAD",):
        method = "GET"
    form: Dict[str, str] = {}
    query: Dict[str, str] = {}
    raw_data: Optional[str] = None
    if data:
        raw_data = data
        data_stripped = data.strip()
        if not ((data_stripped.startswith("{") and data_stripped.endswith("}")) or
                (data_stripped.startswith("[") and data_stripped.endswith("]"))):
            for k, v in parse_qsl(data, keep_blank_values=True):
                form[k] = v
    _q = urlsplit(url).query
    if _q:
        for k, v in parse_qsl(_q, keep_blank_values=True):
            query[k] = v
    return ValidationIntent(
        method=method, url=url, form_parameters=form, query_parameters=query,
        raw_data=raw_data,
    )


def _target_origin(target: Optional[str]) -> Optional[str]:
    """Normalized ``host:port`` of the mission target.

    Explicit ports are honored; otherwise the scheme's default port is used
    (http -> 80, https -> 443, bare hostname -> 80). P6-G: an external host
    without an explicit port must still match same-origin validation
    intents.
    """
    if not target:
        return None
    t = target.strip().strip("`'\"").rstrip('/')
    scheme = ""
    if "://" in t:
        try:
            s = urlsplit(t)
        except ValueError:
            return None
        scheme = (s.scheme or "").lower()
        host = s.hostname or ""
        try:
            port = s.port
        except ValueError:
            return None
    else:
        host, port = t, None
        if host.startswith("[") and "]" in host:
            # bare [v6]:port
            h, _, rest = host[1:].partition("]")
            host = h
            _p = rest.lstrip(":")
            port = int(_p) if _p.isdigit() else None
        elif host.count(":") == 1:
            h, _, p = host.rpartition(":")
            if p.isdigit():
                host, port = h, int(p)
    if not host:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    host = host.strip("[]").lower()
    if host in ("localhost", "::1"):
        host = "127.0.0.1"
    return f"{host}:{port}"


def _url_origin(url: str) -> Optional[str]:
    if not url:
        return None
    url = url.strip().strip("`'\"").rstrip('/')
    try:
        s = urlsplit(url)
    except ValueError:
        return None
    host = s.hostname or ""
    if host in ("localhost", "::1"):
        host = "127.0.0.1"
    try:
        port = s.port
    except ValueError:
        return None
    # P6-G: default-port URLs (no explicit port) use the scheme default so
    # same-origin matching works for external hosts too.
    if port is None:
        port = 443 if (s.scheme or "").lower() == "https" else 80
    return f"{host}:{port}"


def intent_matches_target(intent: ValidationIntent, target: Optional[str]) -> bool:
    """True when the intent URL origin equals the mission target origin.

    Scope cannot expand: a validation intent is only honored against the
    mission target itself, never another loopback service.
    """
    to = _target_origin(target)
    uo = _url_origin(intent.url if intent else "")
    return bool(to and uo and uo == to)


def resolve_validation_intent(intent: Optional[ValidationIntent],
                              target: Optional[str]) -> Optional[List[str]]:
    """Deterministic intent -> safe-capability resolution.

    * HTTP_REQUEST against the LOOPBACK mission target -> ``local_http_fetch``
      argv (GET fetch or POST form submission).
    * HTTP_REQUEST against an authorized NON-LOOPBACK mission target -> the
      gate-routed ``http_request`` argv (P6-G), which executes ONLY through
      the existing SSRF-safe ``url_policy.fetch_with_policy``.
    * Anything else -> None (keeps its normal gate handling; url_policy is
      never bypassed, scope can never expand).

    In every case the result still passes the full gate chain — this only
    picks the transport.
    """
    if intent is None or not intent.url:
        return None
    if not intent_matches_target(intent, target):
        return None
    _to = _target_origin(target)
    _loopback = bool(_to and _to.rsplit(":", 1)[0] == "127.0.0.1")
    data = None
    if intent.method == "POST":
        if intent.form_parameters:
            data = "&".join(f"{k}={v}" for k, v in intent.form_parameters.items())
        elif intent.raw_data is not None:
            data = intent.raw_data
        else:
            return None
        if not data or len(data) > 2048 or ";" in data or "|" in data or "\n" in data:
            return None
    if _loopback:
        if data is not None:
            return ["local_http_fetch", "-m", "POST", "--data", data, intent.url]
        return ["local_http_fetch", intent.url]
    if data is not None:
        return ["http_request", "-m", "POST", "--data", data, intent.url]
    return ["http_request", intent.url]


def rewrite_blocked_http_argv(command: str, target: Optional[str]) -> Optional[List[str]]:
    """Resolve a blocked curl/wget HTTP request to the sanctioned
    ``local_http_fetch`` argv when it targets the mission target.

    Returns the argv list (typed, no shell string round-trip) or None when
    the command is not a rewritable HTTP validation intent (it then keeps
    normal gate handling). The argv still passes the full gate chain; form
    data containing ``;``/``|``/newline is rejected by the gate's flagtext
    rule before anything can execute.
    """
    if not command or not command.strip():
        return None
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    if not argv or argv[0].strip().lower() not in _HTTP_TRANSPORTS:
        return None
    intent = parse_http_intent(argv)
    resolved = resolve_validation_intent(intent, target)
    if not resolved:
        return None
    return resolved


def local_fetch_post_argv(command: str) -> Optional[List[str]]:
    """Typed argv for an already-safe ``local_http_fetch`` POST command.

    The command string may contain ``&`` inside the quoted ``--data`` value
    (form separators), which is safe in argv but trips the conservative
    shell-operator string scan in ``proposal_from_command_string``. This
    re-derives the typed argv so the planner can construct the
    CommandProposal directly. The argv still passes the full gate chain —
    the flagtext rule rejects ``;``/``|``/newline inside ``--data`` and the
    positional URL is checked against the local-fetch scope policy.
    """
    if not command or not command.strip():
        return None
    head = command.strip().split(None, 1)[0]
    if head != "local_http_fetch":
        return None
    if "--data" not in command and "-m POST" not in command \
            and "--method POST" not in command:
        return None
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    if not argv or argv[0] != "local_http_fetch":
        return None
    return argv


def http_request_post_argv(command: str) -> Optional[List[str]]:
    """Typed argv for an already-safe ``http_request`` POST command.

    The command string may contain ``&`` inside the quoted ``--data`` value
    (form separators), which is safe in argv but trips the conservative
    shell-operator string scan in ``proposal_from_command_string``. This
    re-derives the typed argv so the planner can construct the
    CommandProposal directly. The argv still passes the full gate chain —
    the flagtext rule rejects ``;``/``|``/newline inside ``--data`` and the
    positional URL is checked against the SSRF policy.
    """
    if not command or not command.strip():
        return None
    head = command.strip().split(None, 1)[0]
    if head != "http_request":
        return None
    if "--data" not in command and "-m POST" not in command \
            and "--method POST" not in command:
        return None
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    if not argv or argv[0] != "http_request":
        return None
    return argv


def rewrite_blocked_http_command(command: str, target: Optional[str]) -> Optional[str]:
    """String form of :func:`rewrite_blocked_http_argv` (display/audit only).

    Note: for execution the planner uses the argv form directly — the string
    may contain ``&`` inside the quoted ``--data`` value, which is safe in
    argv but would trip a conservative shell-operator string scan.
    """
    resolved = rewrite_blocked_http_argv(command, target)
    if not resolved:
        return None
    return shlex.join(resolved)


def render_intent(intent: ValidationIntent) -> str:
    """Compact human-readable intent (for status/audit/trace messages)."""
    if intent.method == "POST":
        body = "&".join(f"{k}={v}" for k, v in intent.form_parameters.items())
        return f"POST {intent.url} (form: {body or 'none'})"
    return f"GET {intent.url}"
