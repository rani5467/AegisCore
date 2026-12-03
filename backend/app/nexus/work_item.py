"""Persistent pending work item tracking and deterministic fallback recovery.

Preserves the full pending work item:
- target (host / IP)
- port
- application_path
- evidence_refs
- hypothesis (e.g. web_authentication, sql_injection, service_discovery)
- authorization_context
- required_capability (e.g. local_http_fetch, tcp_interact)
- priority
- status (pending, in_progress, completed, failed, blocked)

Ensures fallback recovery selects from persisted, eligible work items,
prioritizing specific application endpoints (e.g. port 8820 /learn/login_form.php)
over generic port-80 reconnaissance.
"""

from __future__ import annotations

import logging
import re
import shlex
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from app.nexus.models import MissionStep
from app.nexus.surface_tracker import is_doc_path

logger = logging.getLogger(__name__)


def get_pending_work_items(state: Any) -> List[Dict[str, Any]]:
    """Retrieve or initialize the pending work items list on state."""
    items = getattr(state, "pending_work_items", None)
    if items is None:
        items = []
        state.pending_work_items = items
    return items


def register_work_item(
    state: Any,
    target: str,
    port: int,
    application_path: str = "/",
    evidence_refs: Optional[List[str]] = None,
    hypothesis: str = "application_investigation",
    authorization_context: Optional[Dict[str, Any]] = None,
    required_capability: str = "local_http_fetch",
    priority: float = 1.0,
) -> Optional[Dict[str, Any]]:
    """Register or update a pending work item with full execution context.
    Suppresses documentation paths and empty targets.
    """
    clean_target = (target or "").strip().lower()
    if not clean_target:
        clean_target = getattr(state, "target", "") or "127.0.0.1"

    # Strip scheme if present in target
    if "://" in clean_target:
        clean_target = urlsplit(clean_target).netloc
    if ":" in clean_target:
        _h, _p_str = clean_target.split(":", 1)
        clean_target = _h
        if not port or port == 80:
            try:
                port = int(_p_str)
            except ValueError:
                pass

    port = int(port or 80)
    path = (application_path or "/").strip()
    if not path.startswith("/"):
        path = "/" + path

    # Suppress documentation and non-app doc paths
    if is_doc_path(path):
        return None

    evidence_list = list(evidence_refs or [])
    auth_ctx = dict(authorization_context or {})
    items = get_pending_work_items(state)

    # Check for existing item matching (target, port, path, hypothesis)
    for existing in items:
        if (
            existing.get("target") == clean_target
            and int(existing.get("port", 80)) == port
            and existing.get("application_path") == path
            and existing.get("hypothesis") == hypothesis
        ):
            # Merge evidence refs
            for ref in evidence_list:
                if ref not in existing.get("evidence_refs", []):
                    existing.setdefault("evidence_refs", []).append(ref)
            if priority > float(existing.get("priority", 0.0)):
                existing["priority"] = priority
            if auth_ctx and not existing.get("authorization_context"):
                existing["authorization_context"] = auth_ctx
            return existing

    item_id = f"wi_{clean_target}_{port}_{len(items) + 1}"
    item = {
        "id": item_id,
        "target": clean_target,
        "port": port,
        "application_path": path,
        "evidence_refs": evidence_list,
        "hypothesis": hypothesis,
        "authorization_context": auth_ctx,
        "required_capability": required_capability or "local_http_fetch",
        "priority": float(priority),
        "status": "pending",
        "created_at": time.time(),
    }
    items.append(item)
    return item


def mark_work_item_status(state: Any, item_id: str, status: str) -> None:
    """Update work item status (pending, in_progress, completed, failed, blocked)."""
    items = get_pending_work_items(state)
    for it in items:
        if it.get("id") == item_id:
            it["status"] = status
            it["updated_at"] = time.time()
            return


def is_path_exhausted(state: Any, url_or_path: str) -> bool:
    """Check if path has already returned repeated 404/error or matches known baseline."""
    clean = url_or_path.lower().strip()
    if is_doc_path(clean):
        return True

    # Check probed urls
    probed = set(getattr(state, "probed_urls", []) or [])
    if clean in probed or (f"POST:{clean}" in probed):
        # Already probed
        pass

    # Check repeated response fingerprints
    rr = getattr(state, "repeated_response_fingerprints", {}) or {}
    for p, fp in rr.items():
        if p in clean or clean in p:
            if fp.get("status_code") in (404, 403, 500) and int(fp.get("count", 0)) >= 2:
                return True

    return False


def sync_pending_work_items(state: Any) -> int:
    """Synchronize pending work items from discovered surfaces, potential findings,
    and service inventory.
    Guarantees that discovered application paths on secondary ports (e.g. 8820)
    are captured as high-priority pending work items.
    """
    count_before = len(get_pending_work_items(state))

    # 1. Sync from surfaces
    reg = getattr(state, "surfaces", {}) or {}
    for key, s in reg.items():
        if not isinstance(s, dict):
            continue
        if s.get("probed") and s.get("status") in ("CONFIRMED", "REFUTED", "ABANDONED"):
            continue
        p = s.get("path", "")
        if not p or is_doc_path(p):
            continue

        host_val = s.get("host", "") or getattr(state, "target", "") or "127.0.0.1"
        port = 80
        target = host_val
        if ":" in host_val:
            parts = host_val.split(":", 1)
            target = parts[0]
            try:
                port = int(parts[1])
            except ValueError:
                port = 80

        val_class = s.get("value_class", "regular")
        prio = float(s.get("priority", 0.0) or s.get("value_score", 0.5))

        # Boost specific application paths and auth/login forms
        hypothesis = "application_investigation"
        if val_class == "auth" or "login" in p.lower() or "signin" in p.lower():
            hypothesis = "web_authentication"
            prio = max(prio, 2.0)
        elif val_class == "api":
            hypothesis = "api_exploration"
            prio = max(prio, 1.5)
        elif val_class == "data":
            hypothesis = "data_access"
            prio = max(prio, 1.3)

        # Non-standard application port bonus (e.g. port 8820)
        if port not in (80, 443):
            prio += 0.5

        register_work_item(
            state,
            target=target,
            port=port,
            application_path=p,
            evidence_refs=list(s.get("evidence_refs", []) or []),
            hypothesis=hypothesis,
            required_capability="local_http_fetch",
            priority=prio,
        )

    # 2. Sync from potential findings
    for pf in getattr(state, "potential_findings", []) or []:
        v_state = getattr(pf, "validation_state", "")
        if v_state in ("CONFIRMED", "REFUTED", "CANCELLED"):
            continue
        try:
            from app.nexus.validation_control import candidate_abandoned, is_candidate_skipped_by_memory
            if candidate_abandoned(state, pf) or is_candidate_skipped_by_memory(state, pf)[0]:
                continue
        except Exception:
            pass
        tgt = getattr(pf, "target", "") or ""
        if not tgt:
            continue
        if "://" in tgt:
            s_url = urlsplit(tgt)
            netloc = s_url.netloc
            path = (s_url.path or "/") + (f"?{s_url.query}" if s_url.query else "")
            host = netloc.split(":")[0]
            port = int(netloc.split(":")[-1]) if ":" in netloc else (443 if s_url.scheme == "https" else 80)
        else:
            host = tgt.split("/")[0]
            port = int(host.split(":")[-1]) if ":" in host else 80
            host = host.split(":")[0]
            path = "/" + "/".join(tgt.split("/")[1:]) if "/" in tgt else "/"

        if is_doc_path(path):
            continue

        prio = float(getattr(pf, "confidence", 0.5))
        if pf.category in ("web_authentication", "sql_injection"):
            prio += 1.0
        if port not in (80, 443):
            prio += 0.5

        register_work_item(
            state,
            target=host,
            port=port,
            application_path=path,
            evidence_refs=list(getattr(pf, "evidence_refs", []) or []),
            hypothesis=pf.category,
            required_capability="local_http_fetch",
            priority=prio,
        )

    # 3. Sync from unassessed services
    inv = getattr(state, "service_inventory", []) or []
    for svc in inv:
        if svc.get("coverage_state") != "assessed" and not svc.get("application_verified", False):
            target = svc.get("target") or getattr(state, "target", "") or "127.0.0.1"
            port = int(svc.get("port", 80))
            proto = (svc.get("application_protocol") or "unknown").lower()
            cap = "local_http_fetch" if proto in ("http", "https", "unknown") or port in (80, 443, 8000, 8080, 8443, 8820, 9020) else "tcp_interact"
            register_work_item(
                state,
                target=target,
                port=port,
                application_path="/",
                evidence_refs=[f"svc:{port}"],
                hypothesis="service_discovery",
                required_capability=cap,
                priority=1.0 if port not in (80, 443) else 0.8,
            )

    return len(get_pending_work_items(state)) - count_before


def get_eligible_work_items(state: Any) -> List[Dict[str, Any]]:
    """Return all pending, non-exhausted work items ordered by priority.
    Higher priority items (e.g. auth endpoints on secondary ports) appear first.
    """
    sync_pending_work_items(state)
    items = get_pending_work_items(state)
    eligible: List[Dict[str, Any]] = []

    existing_cmds = {s.command for s in getattr(state, "steps", []) or [] if s.command}
    probed_urls = set(getattr(state, "probed_urls", []) or [])

    for item in items:
        if item.get("status") not in ("pending", "in_progress"):
            continue

        target = item.get("target", "127.0.0.1")
        port = int(item.get("port", 80))
        path = item.get("application_path", "/")

        if is_doc_path(path):
            item["status"] = "skipped"
            continue

        full_url = f"http://{target}:{port}{path}" if port not in (80, 443) else f"http://{target}{path}"
        if is_path_exhausted(state, full_url) or is_path_exhausted(state, path):
            item["status"] = "exhausted"
            continue

        # Check candidate-level memory suppression and abandonment for work item
        try:
            from app.nexus.models import PotentialFinding
            from app.nexus.validation_control import candidate_abandoned, is_candidate_skipped_by_memory
            _pf_check = PotentialFinding(
                id=item.get("id", "wi_check"),
                category=item.get("hypothesis", ""),
                target=full_url,
                confidence=1.0,
            )
            if is_candidate_skipped_by_memory(state, _pf_check)[0] or candidate_abandoned(state, _pf_check):
                item["status"] = "skipped"
                continue
        except Exception:
            pass

        # Check if already executed
        cmd_get = f"local_http_fetch {full_url}"
        if cmd_get in existing_cmds and path == "/" and item.get("hypothesis") == "service_discovery":
            item["status"] = "completed"
            continue

        eligible.append(item)

    # Sort descending by priority
    eligible.sort(key=lambda it: -float(it.get("priority", 0.0)))
    return eligible


def work_item_to_step(state: Any, item: Dict[str, Any]) -> MissionStep:
    """Transform a pending work item into an executable MissionStep."""
    target = item.get("target", "127.0.0.1")
    port = int(item.get("port", 80))
    path = item.get("application_path", "/")
    hypo = item.get("hypothesis", "application_investigation")

    url = f"http://{target}:{port}{path}" if port not in (80, 443) else f"http://{target}{path}"
    existing_cmds = {s.command for s in getattr(state, "steps", []) or [] if s.command}

    # If it is an auth or login path, probe with login form submission or GET check
    if hypo in ("web_authentication", "sql_injection") or "login" in path.lower() or "signin" in path.lower():
        # Check if GET was already done
        cmd_get = f"local_http_fetch {url}"
        if cmd_get not in existing_cmds:
            return MissionStep(
                id=0,
                description=f"inspect application login form on {target}:{port}: {path}",
                tool="local_http_fetch",
                command=cmd_get,
                status="pending",
                target=url,
            )
        # GET was already done; try credential-injection probe
        payload = '{"email":"admin\'--","password":"x"}'
        cmd_post = f"local_http_fetch -m POST --data {shlex.quote(payload)} {url}"
        return MissionStep(
            id=0,
            description=f"validate auth bypass on {target}:{port}: {path}",
            tool="local_http_fetch",
            command=cmd_post,
            status="pending",
            target=url,
        )

    # General HTTP application endpoint probe
    cmd = f"local_http_fetch {url}"
    return MissionStep(
        id=0,
        description=f"investigate application endpoint on {target}:{port}: {path} ({hypo})",
        tool="local_http_fetch",
        command=cmd,
        status="pending",
        target=url,
    )
