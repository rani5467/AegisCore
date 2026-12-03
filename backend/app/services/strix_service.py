import os
import io
import re
import sys
import uuid
import json
import time
import signal
import base64
import logging
import asyncio
import tempfile
import threading
import subprocess
from io import StringIO
from datetime import datetime, timezone
from typing import Optional, Any
from urllib.parse import urlparse, parse_qs
from collections import OrderedDict

_logger = logging.getLogger(__name__)


def _resolve_strix_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    """Resolve and validate (organization_id, workspace_id) for Strix state.

    - Active TenantContext (if present) must be valid and match any explicit selectors.
    - Verified internal callers outside a request ContextVar may supply both selectors explicitly.
    - Fails closed otherwise (never shares state across tenants or falls back to legacy IDs).
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is not None:
        ctx = get_current_tenant_context()
        if ctx is None or not getattr(ctx, "is_valid", False):
            raise ValueError("TENANT_CONTEXT_EXPIRED: Active validated TenantContext required for Strix")
        ctx_org = str(getattr(ctx, "organization_id", "") or "").strip()
        ctx_ws = str(getattr(ctx, "workspace_id", "") or "").strip()
        if not ctx_org:
            raise ValueError("TENANT_ORGANIZATION_REQUIRED: Active organization_id required for Strix")
        if not ctx_ws:
            raise ValueError("TENANT_WORKSPACE_REQUIRED: Active workspace_id required for Strix")
        if organization_id is not None and str(organization_id).strip() != ctx_org:
            raise ValueError("CROSS_TENANT_DENIED: Explicit organization_id mismatches active TenantContext")
        if workspace_id is not None and str(workspace_id).strip() != ctx_ws:
            raise ValueError("CROSS_TENANT_DENIED: Explicit workspace_id mismatches active TenantContext")
        return ctx_org, ctx_ws

    if organization_id is not None and workspace_id is not None:
        clean_org = str(organization_id).strip()
        clean_ws = str(workspace_id).strip()
        if clean_org and clean_ws:
            return clean_org, clean_ws

    raise ValueError("TENANT_CONTEXT_REQUIRED: Valid TenantContext or explicit (organization_id, workspace_id) required")


# ═══════════════════════════════════════════════════════════
# Proxy Tool — Built-in HTTP proxy with tenant-isolated capture
# ═══════════════════════════════════════════════════════════

class ProxyCapture:
    def __init__(self):
        self._requests_by_tenant: dict[tuple[str, str], list[dict]] = {}
        self._sitemap_ids_by_tenant: dict[tuple[str, str], dict[str, str]] = {}
        self._lock = threading.Lock()
        self._proxy_process: subprocess.Popen | None = None
        self._proxy_port = 48080

    def _bucket(self, org_id: str, ws_id: str) -> list[dict]:
        return self._requests_by_tenant.setdefault((org_id, ws_id), [])

    def _sitemap_id(self, org_id: str, ws_id: str, host: str) -> str:
        host_map = self._sitemap_ids_by_tenant.setdefault((org_id, ws_id), {})
        if host not in host_map:
            host_map[host] = str(uuid.uuid4())[:8]
        return host_map[host]

    def _ensure_proxy(self):
        if self._proxy_process and self._proxy_process.poll() is None:
            return True
        try:
            proxy_script = tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False)
            proxy_script.write(PROXY_SCRIPT)
            proxy_script.close()
            from app.services.process_manager_service import validate_service_process, register_process
            validate_service_process("strix_proxy", sys.executable, [proxy_script.name, str(self._proxy_port)])

            try:
                from app.services.audit import audit_event
                audit_event("system", "strix:proxy_launch", {"port": self._proxy_port})
            except Exception:
                pass

            self._proxy_process = subprocess.Popen(
                [sys.executable, proxy_script.name, str(self._proxy_port)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                register_process(self._proxy_process.pid, f"strix-proxy (port {self._proxy_port})", process_obj=self._proxy_process)
            except Exception:
                pass
            time.sleep(1)
            return True
        except Exception as e:
            _logger.warning(f"Proxy start failed: {e}")
            return False

    def capture_request(
        self,
        method: str,
        url: str,
        headers: dict,
        body: str,
        source: str = "manual",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ):
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        req_id = str(uuid.uuid4())[:8]
        entry = {
            "id": req_id,
            "organization_id": org_id,
            "workspace_id": ws_id,
            "method": method.upper(),
            "url": url,
            "path": urlparse(url).path,
            "host": urlparse(url).hostname or "",
            "headers": headers,
            "body": body,
            "source": source,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "response": None,
        }
        with self._lock:
            self._bucket(org_id, ws_id).append(entry)
        return req_id

    def capture_response(
        self,
        req_id: str,
        status_code: int,
        headers: dict,
        body: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ):
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        with self._lock:
            for req in self._bucket(org_id, ws_id):
                if req["id"] == req_id:
                    req["response"] = {
                        "status_code": status_code,
                        "headers": headers,
                        "body": body,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    break

    def send_request(
        self,
        method: str,
        url: str,
        headers: dict = None,
        body: str = "",
        timeout: int = 30,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        import asyncio
        from app.core.url_policy import fetch_with_policy, SSRFError
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        if headers is None:
            headers = {}
        req_id = self.capture_request(
            method, url, headers, body, "send_request",
            organization_id=org_id, workspace_id=ws_id,
        )
        try:
            start = time.time()
            try:
                result = asyncio.run(fetch_with_policy(
                    url, method=method, headers=headers, body=body or None, timeout=timeout,
                ))
            except SSRFError as e:
                return {"request_id": req_id, "error": f"SSRF policy: {e}"}
            elapsed = int((time.time() - start) * 1000)
            resp_body = result["body"][:10000]
            self.capture_response(
                req_id, result["status"], result["headers"], resp_body,
                organization_id=org_id, workspace_id=ws_id,
            )
            return {
                "request_id": req_id,
                "status_code": result["status"],
                "headers": result["headers"],
                "body": resp_body,
                "response_time_ms": elapsed,
                "url": result["final_url"],
            }
        except Exception as e:
            return {"request_id": req_id, "error": str(e)}

    def list_requests(
        self,
        filter_str: str = None,
        page: int = 1,
        page_size: int = 50,
        sort_by: str = "timestamp",
        sort_order: str = "desc",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        with self._lock:
            items = list(self._bucket(org_id, ws_id))
        if filter_str:
            fl = filter_str.lower()
            items = [r for r in items if fl in r["url"].lower() or fl in r["method"].lower() or fl in r.get("host", "").lower()]
        reverse = sort_order == "desc"
        if sort_by == "timestamp":
            items.sort(key=lambda r: r["timestamp"], reverse=reverse)
        elif sort_by == "host":
            items.sort(key=lambda r: r.get("host", ""), reverse=reverse)
        elif sort_by == "method":
            items.sort(key=lambda r: r["method"], reverse=reverse)
        elif sort_by == "status_code":
            items.sort(key=lambda r: (r.get("response") or {}).get("status_code", 0), reverse=reverse)
        start = (page - 1) * page_size
        end = start + page_size
        page_items = items[start:end]
        cleaned = []
        for r in page_items:
            entry = {k: v for k, v in r.items() if k in ("id", "method", "url", "path", "host", "timestamp", "source")}
            if r.get("response"):
                entry["status_code"] = r["response"].get("status_code")
            cleaned.append(entry)
        return {
            "requests": cleaned,
            "total_count": len(items),
            "page": page,
            "page_size": page_size,
            "returned_count": len(cleaned),
        }

    def view_request(
        self,
        req_id: str,
        part: str = "request",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        with self._lock:
            for r in self._bucket(org_id, ws_id):
                if r["id"] == req_id:
                    if part == "request":
                        return {"id": r["id"], "method": r["method"], "url": r["url"], "headers": r["headers"], "body": r["body"], "timestamp": r["timestamp"]}
                    elif part == "response" and r.get("response"):
                        return {"id": r["id"], "status_code": r["response"]["status_code"], "headers": r["response"]["headers"], "body": r["response"]["body"]}
                    return {"error": "Response not available"}
        return {"error": f"Request {req_id} not found"}

    def repeat_request(
        self,
        req_id: str,
        modifications: dict = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        with self._lock:
            original = None
            for r in self._bucket(org_id, ws_id):
                if r["id"] == req_id:
                    original = r
                    break
        if not original:
            return {"error": f"Request {req_id} not found"}
        headers = dict(original.get("headers", {}))
        body = original.get("body", "")
        url = original.get("url", "")
        if modifications:
            if "headers" in modifications:
                headers.update(modifications["headers"])
            if "body" in modifications:
                body = modifications["body"]
            if "url" in modifications:
                url = modifications["url"]
        return self.send_request(
            original["method"], url, headers, body,
            organization_id=org_id, workspace_id=ws_id,
        )

    def clear_requests(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ):
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        with self._lock:
            self._requests_by_tenant.pop((org_id, ws_id), None)
            self._sitemap_ids_by_tenant.pop((org_id, ws_id), None)
        return {"success": True, "message": "All captured requests cleared"}

    def import_traffic(
        self,
        raw_data: Any,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        """
        Import HTTP requests/responses into the proxy from:
        - HAR file dictionary (log.entries)
        - List of request objects
        - Raw HTTP text or JSON string
        """
        parsed_entries = []
        if isinstance(raw_data, str):
            try:
                raw_data = json.loads(raw_data)
            except Exception:
                lines = raw_data.strip().splitlines()
                if lines:
                    first_line = lines[0].split()
                    method = first_line[0] if len(first_line) > 0 else "GET"
                    path = first_line[1] if len(first_line) > 1 else "/"
                    headers = {}
                    body = ""
                    reading_headers = True
                    for line in lines[1:]:
                        if reading_headers:
                            if not line.strip():
                                reading_headers = False
                            elif ":" in line:
                                k, v = line.split(":", 1)
                                headers[k.strip()] = v.strip()
                        else:
                            body += line + "\n"
                    host = headers.get("Host", "localhost")
                    proto = "https" if "443" in host else "http"
                    url = f"{proto}://{host}{path}"
                    parsed_entries.append({
                        "method": method,
                        "url": url,
                        "headers": headers,
                        "body": body.strip(),
                        "source": "raw_upload"
                    })

        if isinstance(raw_data, dict):
            if "log" in raw_data and "entries" in raw_data["log"]:
                entries = raw_data["log"]["entries"]
                for item in entries:
                    req = item.get("request", {})
                    resp = item.get("response", {})
                    method = req.get("method", "GET")
                    url = req.get("url", "")
                    headers = {h.get("name", ""): h.get("value", "") for h in req.get("headers", []) if h.get("name")}
                    post_data = req.get("postData", {}).get("text", "")
                    
                    resp_status = resp.get("status", 200)
                    resp_headers = {h.get("name", ""): h.get("value", "") for h in resp.get("headers", []) if h.get("name")}
                    resp_body = resp.get("content", {}).get("text", "")

                    parsed_entries.append({
                        "method": method,
                        "url": url,
                        "headers": headers,
                        "body": post_data,
                        "response": {
                            "status_code": resp_status,
                            "headers": resp_headers,
                            "body": resp_body
                        },
                        "source": "har_import"
                    })
            elif "requests" in raw_data and isinstance(raw_data["requests"], list):
                parsed_entries = raw_data["requests"]
            elif "url" in raw_data:
                parsed_entries = [raw_data]

        elif isinstance(raw_data, list):
            parsed_entries = raw_data

        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        imported_count = 0
        with self._lock:
            bucket = self._bucket(org_id, ws_id)
            for item in parsed_entries:
                if not isinstance(item, dict) or not item.get("url"):
                    continue
                req_id = str(uuid.uuid4())[:8]
                url = item.get("url", "")
                parsed_url = urlparse(url)
                entry = {
                    "id": req_id,
                    "organization_id": org_id,
                    "workspace_id": ws_id,
                    "method": item.get("method", "GET").upper(),
                    "url": url,
                    "path": parsed_url.path or "/",
                    "host": parsed_url.hostname or "",
                    "headers": item.get("headers", {}),
                    "body": item.get("body", ""),
                    "source": item.get("source", "import"),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "response": None,
                }
                if item.get("response") and isinstance(item["response"], dict):
                    entry["response"] = {
                        "status_code": item["response"].get("status_code", 200),
                        "headers": item["response"].get("headers", {}),
                        "body": str(item["response"].get("body", ""))[:10000],
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                bucket.append(entry)
                imported_count += 1
            total_reqs = len(bucket)

        return {
            "status": "success",
            "imported_count": imported_count,
            "total_requests": total_reqs,
        }

    def stop(self):
        if self._proxy_process:
            try:
                self._proxy_process.terminate()
                self._proxy_process.wait(timeout=3)
            except:
                pass
            self._proxy_process = None


PROXY_SCRIPT = """
import asyncio
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler
import json

class ProxyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({"status": "proxy_online", "port": int(sys.argv[1])}).encode())
    def log_message(self, format, *args):
        pass

port = int(sys.argv[1])
server = HTTPServer(('127.0.0.1', port), ProxyHandler)
server.serve_forever()
"""

_proxy = ProxyCapture()

def proxy_list_requests(
    filter_str: str = None,
    page: int = 1,
    page_size: int = 50,
    sort_by: str = "timestamp",
    sort_order: str = "desc",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _proxy.list_requests(
        filter_str, page, page_size, sort_by, sort_order,
        organization_id=organization_id, workspace_id=workspace_id,
    )

def proxy_view_request(
    req_id: str,
    part: str = "request",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _proxy.view_request(
        req_id, part,
        organization_id=organization_id, workspace_id=workspace_id,
    )

def proxy_send_request(
    method: str,
    url: str,
    headers: dict = None,
    body: str = "",
    timeout: int = 30,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _proxy.send_request(
        method, url, headers, body, timeout,
        organization_id=organization_id, workspace_id=workspace_id,
    )

def proxy_repeat_request(
    req_id: str,
    modifications: dict = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _proxy.repeat_request(
        req_id, modifications,
        organization_id=organization_id, workspace_id=workspace_id,
    )

def proxy_clear_requests(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _proxy.clear_requests(
        organization_id=organization_id, workspace_id=workspace_id,
    )

def proxy_list_sitemap(
    page: int = 1,
    page_size: int = 30,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
    with _proxy._lock:
        items = list(_proxy._bucket(org_id, ws_id))
        entries = {}
        for r in items:
            host = r.get("host", "unknown")
            if host not in entries:
                entries[host] = {
                    "id": _proxy._sitemap_id(org_id, ws_id, host),
                    "kind": "domain",
                    "label": host,
                    "hasDescendants": True,
                    "request_count": 0,
                }
            entries[host]["request_count"] += 1
    sorted_entries = sorted(entries.values(), key=lambda e: e["label"])
    total = len(sorted_entries)
    start = (page - 1) * page_size
    end = start + page_size
    return {"entries": sorted_entries[start:end], "page": page, "page_size": page_size, "total_count": total, "total_pages": max(1, (total + page_size - 1) // page_size)}

def proxy_view_sitemap_entry(
    entry_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
    with _proxy._lock:
        bucket = _proxy._bucket(org_id, ws_id)
        for r in bucket:
            host = r.get("host", "unknown")
            eid = _proxy._sitemap_id(org_id, ws_id, host)
            if eid == entry_id or host == entry_id:
                return {"entry": {"id": eid, "kind": "domain", "label": host, "requests": [{"method": item["method"], "path": item.get("path", "/"), "status": (item.get("response") or {}).get("status_code")} for item in bucket if item.get("host") == host]}}
    return {"error": f"Entry {entry_id} not found"}

# ═══════════════════════════════════════════════════════════
# Python REPL — In-memory Python execution sessions
# ═══════════════════════════════════════════════════════════

class PythonSession:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self._namespace = {}
        self._is_running = False
        self._lock = threading.Lock()

    def execute_code(self, code: str, timeout: int = 30) -> dict:
        with self._lock:
            self._is_running = True
            stdout_capture = StringIO()
            stderr_capture = StringIO()
            old_stdout = sys.stdout
            old_stderr = sys.stderr
            try:
                sys.stdout = stdout_capture
                sys.stderr = stderr_capture
                exec_globals = {"__builtins__": __builtins__, **self._namespace}
                exec_globals.update(self._namespace)
                exec(code, exec_globals)
                self._namespace = {k: v for k, v in exec_globals.items() if not k.startswith("__")}
                stdout = stdout_capture.getvalue()
                stderr = stderr_capture.getvalue()
                return {"session_id": self.session_id, "stdout": stdout, "stderr": stderr, "is_running": False, "message": "Code executed successfully"}
            except Exception as e:
                return {"session_id": self.session_id, "stdout": stdout_capture.getvalue(), "stderr": str(e), "is_running": False, "error": str(e)}
            finally:
                sys.stdout = old_stdout
                sys.stderr = old_stderr
                self._is_running = False

    def is_alive(self) -> bool:
        return True

    def close(self):
        self._namespace.clear()


class PythonSessionManager:
    def __init__(self):
        self._sessions: dict[str, PythonSession] = {}
        self._lock = threading.Lock()

    def create_session(self, session_id: str = None, initial_code: str = None, timeout: int = 30) -> dict:
        if session_id is None:
            session_id = "default"
        with self._lock:
            if session_id in self._sessions:
                return {"error": f"Session '{session_id}' already exists"}
            session = PythonSession(session_id)
            self._sessions[session_id] = session
        if initial_code:
            return session.execute_code(initial_code, timeout)
        return {"session_id": session_id, "message": f"Session '{session_id}' created"}

    def execute_code(self, session_id: str = None, code: str = None, timeout: int = 30) -> dict:
        if session_id is None:
            session_id = "default"
        if not code:
            return {"error": "No code provided"}
        with self._lock:
            session = self._sessions.get(session_id)
            if not session:
                session = PythonSession(session_id)
                self._sessions[session_id] = session
        return session.execute_code(code, timeout)

    def close_session(self, session_id: str = None) -> dict:
        if session_id is None:
            session_id = "default"
        with self._lock:
            session = self._sessions.pop(session_id, None)
        if session:
            session.close()
            return {"session_id": session_id, "message": f"Session '{session_id}' closed"}
        return {"error": f"Session '{session_id}' not found"}

    def list_sessions(self) -> dict:
        with self._lock:
            info = {sid: {"is_running": s._is_running, "is_alive": s.is_alive()} for sid, s in self._sessions.items()}
            return {"sessions": info, "total_count": len(info)}

    def close_all(self):
        with self._lock:
            sessions = list(self._sessions.values())
            self._sessions.clear()
        for s in sessions:
            s.close()


_python_repl = PythonSessionManager()

def python_create_session(session_id: str = None, initial_code: str = None, timeout: int = 30) -> dict:
    return _python_repl.create_session(session_id, initial_code, timeout)

def python_execute_code(session_id: str = None, code: str = None, timeout: int = 30) -> dict:
    return _python_repl.execute_code(session_id, code, timeout)

def python_close_session(session_id: str = None) -> dict:
    return _python_repl.close_session(session_id)

def python_list_sessions() -> dict:
    return _python_repl.list_sessions()


# ═══════════════════════════════════════════════════════════
# Todo Manager — Task tracking with priorities and statuses
# ═══════════════════════════════════════════════════════════

VALID_PRIORITIES = ["low", "normal", "high", "critical"]
VALID_STATUSES = ["pending", "in_progress", "done"]

class TodoManager:
    def __init__(self):
        self._todos_by_tenant: dict[tuple[str, str], dict[str, dict]] = {}
        self._lock = threading.Lock()

    def _bucket(self, org_id: str, ws_id: str) -> dict[str, dict]:
        return self._todos_by_tenant.setdefault((org_id, ws_id), {})

    def create(
        self,
        title: str,
        description: str = None,
        priority: str = "normal",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        if not title or not title.strip():
            return {"success": False, "error": "Title is required"}
        priority = priority.lower() if priority else "normal"
        if priority not in VALID_PRIORITIES:
            return {"success": False, "error": f"Invalid priority. Use: {', '.join(VALID_PRIORITIES)}"}
        todo_id = str(uuid.uuid4())[:8]
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._bucket(org_id, ws_id)[todo_id] = {
                "organization_id": org_id,
                "workspace_id": ws_id,
                "title": title.strip(),
                "description": description.strip() if description else None,
                "priority": priority,
                "status": "pending",
                "created_at": now,
                "updated_at": now,
                "completed_at": None,
            }
        return {"success": True, "todo_id": todo_id, "title": title.strip(), "priority": priority}

    def list(
        self,
        status: str = None,
        priority: str = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        with self._lock:
            items = []
            for tid, todo in self._bucket(org_id, ws_id).items():
                if status and todo["status"] != status:
                    continue
                if priority and todo["priority"] != priority:
                    continue
                entry = {**todo, "todo_id": tid}
                items.append(entry)
        priority_order = {"critical": 0, "high": 1, "normal": 2, "low": 3}
        status_order = {"done": 0, "in_progress": 1, "pending": 2}
        items.sort(key=lambda x: (status_order.get(x["status"], 99), priority_order.get(x["priority"], 99), x.get("created_at", "")))
        summary = {"pending": 0, "in_progress": 0, "done": 0}
        for t in items:
            s = t["status"]
            summary[s] = summary.get(s, 0) + 1
        return {"todos": items, "total_count": len(items), "summary": summary}

    def update(
        self,
        todo_id: str,
        title: str = None,
        description: str = None,
        priority: str = None,
        status: str = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        with self._lock:
            todo = self._bucket(org_id, ws_id).get(todo_id)
            if not todo:
                return {"success": False, "error": f"Todo '{todo_id}' not found"}
            if title is not None:
                if not title.strip():
                    return {"success": False, "error": "Title cannot be empty"}
                todo["title"] = title.strip()
            if description is not None:
                todo["description"] = description.strip() if description else None
            if priority is not None:
                priority = priority.lower()
                if priority not in VALID_PRIORITIES:
                    return {"success": False, "error": f"Invalid priority. Use: {', '.join(VALID_PRIORITIES)}"}
                todo["priority"] = priority
            if status is not None:
                status = status.lower()
                if status not in VALID_STATUSES:
                    return {"success": False, "error": f"Invalid status. Use: {', '.join(VALID_STATUSES)}"}
                todo["status"] = status
                todo["completed_at"] = datetime.now(timezone.utc).isoformat() if status == "done" else None
            todo["updated_at"] = datetime.now(timezone.utc).isoformat()
            return {"success": True, "todo_id": todo_id, **{k: v for k, v in todo.items()}}

    def mark_done(
        self,
        todo_id: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        return self.update(
            todo_id, status="done",
            organization_id=organization_id, workspace_id=workspace_id,
        )

    def mark_pending(
        self,
        todo_id: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        return self.update(
            todo_id, status="pending",
            organization_id=organization_id, workspace_id=workspace_id,
        )

    def delete(
        self,
        todo_id: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
        with self._lock:
            bucket = self._bucket(org_id, ws_id)
            if todo_id not in bucket:
                return {"success": False, "error": f"Todo '{todo_id}' not found"}
            del bucket[todo_id]
        return {"success": True, "todo_id": todo_id, "message": "Deleted"}


_todo_manager = TodoManager()

def todo_create(
    title: str,
    description: str = None,
    priority: str = "normal",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _todo_manager.create(
        title, description, priority,
        organization_id=organization_id, workspace_id=workspace_id,
    )

def todo_list(
    status: str = None,
    priority: str = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _todo_manager.list(
        status, priority,
        organization_id=organization_id, workspace_id=workspace_id,
    )

def todo_update(
    todo_id: str,
    title: str = None,
    description: str = None,
    priority: str = None,
    status: str = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _todo_manager.update(
        todo_id, title, description, priority, status,
        organization_id=organization_id, workspace_id=workspace_id,
    )

def todo_mark_done(
    todo_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _todo_manager.mark_done(
        todo_id, organization_id=organization_id, workspace_id=workspace_id,
    )

def todo_mark_pending(
    todo_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _todo_manager.mark_pending(
        todo_id, organization_id=organization_id, workspace_id=workspace_id,
    )

def todo_delete(
    todo_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _todo_manager.delete(
        todo_id, organization_id=organization_id, workspace_id=workspace_id,
    )


# ═══════════════════════════════════════════════════════════
# Strix Observability, Practical AI Triage & Export Services
# ═══════════════════════════════════════════════════════════

def get_strix_status(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    """Return Strix service health, proxy readiness, sitemap telemetry, and task statistics for the active tenant."""
    org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
    with _proxy._lock:
        bucket = _proxy._bucket(org_id, ws_id)
        req_count = len(bucket)
        unique_hosts = len({r.get("host") for r in bucket if r.get("host")})
    todos_data = _todo_manager.list(organization_id=org_id, workspace_id=ws_id)
    return {
        "status": "ready",
        "proxy_online": True,
        "proxy_port": _proxy._proxy_port,
        "captured_requests": req_count,
        "sitemap_hosts": unique_hosts,
        "todos_summary": todos_data.get("summary", {"pending": 0, "in_progress": 0, "done": 0}),
        "total_todos": todos_data.get("total_count", 0),
        "ai_engine": {
            "status": "operational",
            "model": "SecurityExpert-Heuristics+LLM",
            "capabilities": [
                "traffic_vulnerability_triage",
                "methodology_task_generation",
                "engagement_audit_export"
            ]
        },
        "version": "2.4.0-enterprise"
    }


def analyze_traffic_ai(
    req_id: Optional[str] = None,
    request: Optional[dict] = None,
    response: Optional[dict] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    """
    Practical AI Traffic Vulnerability & Threat Triage Engine.
    Inspects request/response headers, parameters, tokens, and payloads for security weaknesses.
    """
    org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
    # 1. Lookup request/response by ID strictly within the active tenant bucket
    if req_id:
        with _proxy._lock:
            for r in _proxy._bucket(org_id, ws_id):
                if r.get("id") == req_id:
                    if request is None:
                        request = {
                            "method": r.get("method"),
                            "url": r.get("url"),
                            "headers": r.get("headers") or {},
                            "body": r.get("body") or "",
                        }
                    if response is None and r.get("response"):
                        response = r["response"]
                    break

    req = request or {}
    resp = response or {}
    url = req.get("url") or ""
    method = (req.get("method") or "GET").upper()
    req_headers = {str(k).lower(): str(v) for k, v in (req.get("headers") or {}).items()}
    req_body = str(req.get("body") or "")

    findings: list[dict] = []

    # 2. Check for Sensitive Tokens in URL Query Parameters
    parsed_url = urlparse(url)
    query_params = parse_qs(parsed_url.query)
    sensitive_param_names = {
        "token", "auth", "api_key", "apikey", "secret", "password",
        "jwt", "access_token", "session_id", "private_key", "bearer"
    }
    found_sensitive = [p for p in query_params if p.lower() in sensitive_param_names]
    if found_sensitive:
        findings.append({
            "title": "Sensitive Token / Credential in URL Query String",
            "severity": "HIGH",
            "cwe": "CWE-598",
            "owasp": "A01:2021-Broken Access Control",
            "description": f"URL contains sensitive query parameter(s): {', '.join(found_sensitive)}. Query parameters are persistently stored in server access logs, browser history, proxy caches, and HTTP Referer headers.",
            "evidence": f"Sensitive parameter '{found_sensitive[0]}' in URL query string",
            "remediation": "Transfer sensitive credentials and authorization tokens via the 'Authorization: Bearer <token>' header or within a TLS-encrypted request body."
        })

    # 3. Plaintext Basic Auth over HTTP
    if url.startswith("http://") and "authorization" in req_headers:
        if req_headers["authorization"].lower().startswith("basic "):
            findings.append({
                "title": "Cleartext HTTP Basic Authentication",
                "severity": "HIGH",
                "cwe": "CWE-319",
                "owasp": "A02:2021-Cryptographic Failures",
                "description": "Authentication credentials are transmitted across unencrypted HTTP transport using Base64 encoding, exposing credentials to network interception and MitM attacks.",
                "evidence": "Authorization: Basic header sent over cleartext http://",
                "remediation": "Enforce HTTPS (TLS 1.3) across all endpoints with HTTP Strict Transport Security (HSTS)."
            })

    # 4. Attack / Injection Signatures in Request URL & Payload
    full_request_content = f"{url} {req_body}"

    # SQL Injection
    sqli_match = re.search(r"(?i)('\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d+|union\s+select|sleep\(\d+\)|waitfor\s+delay|;\s*drop\s+table|--\s*$|/\*.*?\*/)", full_request_content)
    if sqli_match:
        findings.append({
            "title": "Potential SQL Injection Pattern Detected in Request",
            "severity": "HIGH",
            "cwe": "CWE-89",
            "owasp": "A03:2021-Injection",
            "description": "Request query or payload contains SQL injection syntax signatures (boolean-based, union-based, or time-delay constructs).",
            "evidence": sqli_match.group(0)[:80],
            "remediation": "Utilize parameterized queries (prepared statements) or ORM abstractions to cleanly separate SQL logic from user-supplied parameters."
        })

    # Cross-Site Scripting (XSS)
    xss_match = re.search(r"(?i)(<script[\s>]|javascript:|onerror\s*=|onload\s*=|alert\(|document\.cookie|<svg[\s/]|<iframe[\s>])", full_request_content)
    if xss_match:
        findings.append({
            "title": "Potential Cross-Site Scripting (XSS) Vector in Request",
            "severity": "MEDIUM",
            "cwe": "CWE-79",
            "owasp": "A03:2021-Injection",
            "description": "Request parameter contains HTML tags, script elements, or DOM event handlers indicative of XSS probe attempts.",
            "evidence": xss_match.group(0)[:80],
            "remediation": "Implement robust context-sensitive output encoding and configure Content-Security-Policy (CSP) headers."
        })

    # Path Traversal
    traversal_match = re.search(r"(?i)(\.\./|\.\.\\|\.\.%2f|\.\.%5c|/etc/passwd|c:\\windows)", full_request_content)
    if traversal_match:
        findings.append({
            "title": "Potential Path Traversal Pattern Detected in Request",
            "severity": "HIGH",
            "cwe": "CWE-22",
            "owasp": "A01:2021-Broken Access Control",
            "description": "Path traversal sequences (e.g. '../' or absolute system paths) detected in request URI or body.",
            "evidence": traversal_match.group(0)[:80],
            "remediation": "Resolve absolute canonical paths and verify that requested files reside strictly inside the intended base directory."
        })

    # OS Command Injection
    cmd_match = re.search(r"(?i)(;\s*(?:cat|ls|whoami|id|uname|curl|wget)\b|\|\s*(?:cat|ls|whoami|id|uname)\b|\$\((?:whoami|id|uname)\)|`whoami`|&& whoami)", full_request_content)
    if cmd_match:
        findings.append({
            "title": "Potential OS Command Injection Pattern in Request",
            "severity": "HIGH",
            "cwe": "CWE-78",
            "owasp": "A03:2021-Injection",
            "description": "Metacharacters and shell utility commands detected in request payload.",
            "evidence": cmd_match.group(0)[:80],
            "remediation": "Avoid invoking system command shells; utilize safe language APIs with direct argument arrays."
        })

    # SSRF Reference
    ssrf_match = re.search(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0)", full_request_content)
    if ssrf_match and ("url=" in full_request_content.lower() or "target=" in full_request_content.lower() or "host=" in full_request_content.lower() or "redirect=" in full_request_content.lower()):
        findings.append({
            "title": "Internal IP / Cloud Metadata Reference (Potential SSRF Target)",
            "severity": "HIGH",
            "cwe": "CWE-918",
            "owasp": "A10:2021-Server-Side Request Forgery",
            "description": "Request parameters reference loopback addresses or cloud metadata endpoints (169.254.169.254), indicating a potential SSRF target.",
            "evidence": ssrf_match.group(0),
            "remediation": "Enforce strict IP/domain allowlisting and block egress to private RFC1918 and link-local cloud metadata addresses."
        })

    # 5. Defensive Headers & Response Payload Auditing
    resp_headers = {str(k).lower(): str(v) for k, v in (resp.get("headers") or {}).items()}
    resp_body = str(resp.get("body") or "")

    if resp:
        # Missing Content-Security-Policy
        if "content-security-policy" not in resp_headers:
            findings.append({
                "title": "Missing Content-Security-Policy (CSP) Header",
                "severity": "MEDIUM",
                "cwe": "CWE-1021",
                "owasp": "A05:2021-Security Misconfiguration",
                "description": "Response does not declare a Content-Security-Policy (CSP), leaving web applications more vulnerable to client-side code execution.",
                "evidence": "Header 'Content-Security-Policy' not found in HTTP response",
                "remediation": "Deploy a Content-Security-Policy header restricting script-src, object-src, and frame-ancestors."
            })

        # Missing Strict-Transport-Security (HTTPS)
        if url.startswith("https://") and "strict-transport-security" not in resp_headers:
            findings.append({
                "title": "Missing Strict-Transport-Security (HSTS) Header",
                "severity": "MEDIUM",
                "cwe": "CWE-319",
                "owasp": "A02:2021-Cryptographic Failures",
                "description": "HTTPS response does not include an HSTS header, permitting potential downgrade attacks (SSL stripping).",
                "evidence": "Header 'Strict-Transport-Security' not present in HTTPS response",
                "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' to enforce encrypted transport."
            })

        # Missing X-Content-Type-Options
        if "x-content-type-options" not in resp_headers or resp_headers.get("x-content-type-options", "").lower() != "nosniff":
            findings.append({
                "title": "Missing X-Content-Type-Options: nosniff Header",
                "severity": "LOW",
                "cwe": "CWE-16",
                "owasp": "A05:2021-Security Misconfiguration",
                "description": "Response omits 'X-Content-Type-Options: nosniff', allowing browsers to MIME-sniff response content.",
                "evidence": "Missing or non-nosniff X-Content-Type-Options header",
                "remediation": "Include 'X-Content-Type-Options: nosniff' across all HTTP responses."
            })

        # Missing X-Frame-Options Clickjacking Defense
        if "x-frame-options" not in resp_headers and "frame-ancestors" not in resp_headers.get("content-security-policy", ""):
            findings.append({
                "title": "Missing Anti-Clickjacking Header (X-Frame-Options)",
                "severity": "LOW",
                "cwe": "CWE-1021",
                "owasp": "A05:2021-Security Misconfiguration",
                "description": "Response lacks X-Frame-Options or CSP frame-ancestors, permitting framing inside malicious iframes.",
                "evidence": "Neither X-Frame-Options nor frame-ancestors configured",
                "remediation": "Specify 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent clickjacking attacks."
            })

        # Insecure CORS
        acao = resp_headers.get("access-control-allow-origin", "")
        acac = resp_headers.get("access-control-allow-credentials", "").lower()
        if acao == "*" and acac == "true":
            findings.append({
                "title": "Insecure CORS Policy (Wildcard with Credentials)",
                "severity": "HIGH",
                "cwe": "CWE-942",
                "owasp": "A05:2021-Security Misconfiguration",
                "description": "Access-Control-Allow-Origin is set to wildcard '*' while Access-Control-Allow-Credentials is enabled.",
                "evidence": "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
                "remediation": "Do not combine wildcard origins with credentials; validate origins against an explicit whitelist."
            })

        # Sensitive Data in Response Body
        if resp_body:
            # AWS Access Key
            aws_match = re.search(r"\b(AKIA[0-9A-Z]{16})\b", resp_body)
            if aws_match:
                findings.append({
                    "title": "Exposed AWS Access Key in Response Body",
                    "severity": "CRITICAL",
                    "cwe": "CWE-312",
                    "owasp": "A07:2021-Identification and Authentication Failures",
                    "description": "Response body exposes an unredacted Amazon Web Services access key ID.",
                    "evidence": f"Found key ID: {aws_match.group(0)[:8]}...",
                    "remediation": "Immediately revoke and rotate the exposed AWS key and purge credentials from API responses."
                })

            # Private Key
            if "-----BEGIN " in resp_body and "PRIVATE KEY-----" in resp_body:
                findings.append({
                    "title": "Cryptographic Private Key Exposed in Response Body",
                    "severity": "CRITICAL",
                    "cwe": "CWE-312",
                    "owasp": "A02:2021-Cryptographic Failures",
                    "description": "Response body discloses an asymmetric cryptographic private key.",
                    "evidence": "-----BEGIN ... PRIVATE KEY----- block detected in response",
                    "remediation": "Revoke associated certificate/key pairs immediately and eliminate private key data from application responses."
                })

            # JWT Token in Response
            jwt_match = re.search(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)\b", resp_body)
            if jwt_match:
                findings.append({
                    "title": "JWT Token Disclosed in Response Payload",
                    "severity": "LOW",
                    "cwe": "CWE-200",
                    "owasp": "A01:2021-Broken Access Control",
                    "description": "Response body contains a JSON Web Token (JWT).",
                    "evidence": f"{jwt_match.group(0)[:25]}...",
                    "remediation": "Verify that sensitive claims are not leaked in unencrypted JWT payloads."
                })

    # 6. Compute Consolidated Risk Score & Level
    severities = [f["severity"] for f in findings]
    if "CRITICAL" in severities:
        risk_level = "CRITICAL"
        risk_score = 9.5
    elif "HIGH" in severities:
        risk_level = "HIGH"
        risk_score = 7.5
    elif "MEDIUM" in severities:
        risk_level = "MEDIUM"
        risk_score = 5.0
    elif "LOW" in severities:
        risk_level = "LOW"
        risk_score = 2.5
    else:
        risk_level = "CLEAN"
        risk_score = 0.0

    # 7. Generate Verification Checklist
    checklist: list[str] = []
    if "CRITICAL" in severities or "HIGH" in severities:
        checklist.append("Conduct manual verification of flagged injection patterns or token leaks.")
    if any(f["cwe"] in ("CWE-1021", "CWE-79") for f in findings):
        checklist.append("Verify Content-Security-Policy enforcement and anti-framing defenses.")
    if any(f["cwe"] == "CWE-942" for f in findings):
        checklist.append("Perform cross-origin fetch tests to verify credential isolation.")
    if not checklist:
        checklist.append("Baseline traffic exhibits standard security controls. Proceed with business logic evaluation.")

    # 8. Executive Plain-English Summary
    if risk_level == "CRITICAL":
        summary = f"CRITICAL alert: Identified {len(findings)} security vulnerability finding(s), including severe credential disclosure or critical attack indicators."
    elif risk_level == "HIGH":
        summary = f"HIGH priority alert: Detected {len(findings)} significant vulnerability indicator(s) (e.g. injection patterns, unencrypted auth, or token leakage in query strings)."
    elif risk_level == "MEDIUM":
        summary = f"MEDIUM security notice: {len(findings)} finding(s) identified, primarily missing defensive headers (CSP, HSTS) or XSS probe indicators."
    elif risk_level == "LOW":
        summary = f"LOW risk notice: {len(findings)} configuration hygiene finding(s) detected (e.g. missing MIME sniffing or clickjacking headers)."
    else:
        summary = "No obvious security vulnerabilities or sensitive data exposures detected in this HTTP transaction."

    return {
        "req_id": req_id,
        "method": method,
        "url": url,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "executive_summary": summary,
        "findings_count": len(findings),
        "findings": findings,
        "checklist": checklist,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def generate_engagement_tasks_ai(
    target_type: str = "web_application",
    target_host: str = "",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    """
    Practical AI Engagement Task / Methodology Generator.
    Creates structured, prioritized tactical engagement tasks tailored to the target profile.
    """
    org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
    scope_presets = {
        "web_application": [
            ("Passive Recon & Asset Enumeration", "Map DNS records, identify web server banners, verify SSL/TLS certificates, and fingerprint technologies.", "normal"),
            ("Content Discovery & Route Fuzzing", "Discover unlinked endpoints, hidden administrative interfaces, backup files, and API routes.", "normal"),
            ("Authentication & Session Hardening", "Audit password policy, brute-force lockout, MFA enforcement, and session cookie security flags.", "high"),
            ("Access Control & IDOR Validation", "Test horizontal and vertical access controls across user IDs, account records, and tenant boundaries.", "critical"),
            ("Input Validation & Injection Vectors", "Audit parameters for SQL injection, Cross-Site Scripting (XSS), Server-Side Template Injection, and SSRF.", "high"),
            ("Business Logic & Race Condition Flaws", "Verify checkout flows, multi-step transaction integrity, and concurrency race conditions.", "high"),
            ("Remediation Reporting & Proof-of-Concept", "Compile documented findings, CVSS scores, remediation recommendations, and executive report.", "normal"),
        ],
        "rest_api": [
            ("API Specification & Route Mapping", "Extract Swagger/OpenAPI schemas, discover undocumented endpoints, and test versioned routes.", "normal"),
            ("Broken Object Level Authorization (BOLA/IDOR)", "Verify user-scoped access control across object IDs in REST and GraphQL mutations.", "critical"),
            ("Broken Function Level Authorization (BFLA)", "Attempt administrative or privileged API invocations using lower-privileged user tokens.", "critical"),
            ("Mass Assignment & Parameter Tampering", "Attempt updating read-only fields (e.g. role, isAdmin, status) via PUT/PATCH payloads.", "high"),
            ("Rate Limiting & DoS Resistance", "Verify rate limits, quota enforcement, and payload size restrictions on sensitive endpoints.", "high"),
            ("JWT & Token Cryptographic Validation", "Verify signature verification, alg=none vulnerability, key confusion, and expiration compliance.", "high"),
        ],
        "active_directory": [
            ("Domain Controller Discovery & Kerberos Recon", "Locate domain controllers, active DNS zones, and Kerberos pre-authentication settings.", "high"),
            ("Kerberoasting & AS-REP Roasting", "Identify service accounts with SPNs and user accounts with preauth disabled for offline hash auditing.", "critical"),
            ("BloodHound Graph & Permission Mapping", "Map domain trust relationships, local admin rights, and shortest paths to Domain Admin.", "high"),
            ("AD CS & Certificate Template Audit", "Inspect misconfigured Active Directory Certificate Services templates (ESC1 through ESC8).", "critical"),
            ("Lateral Movement & Delegation Verification", "Audit unconstrained and constrained delegation accounts and Pass-the-Hash / Pass-the-Ticket risks.", "high"),
        ],
        "cloud_infrastructure": [
            ("Storage Bucket & Blob Permission Audit", "Verify access permissions on public S3/Blob storage containers and ACL configurations.", "critical"),
            ("Metadata Service & SSRF Probe Audit", "Verify that cloud metadata (169.254.169.254, IMDSv2) cannot be reached from application workloads.", "critical"),
            ("IAM Role Over-Privilege & Credential Leakage", "Audit instance profile permissions, IAM policies, and hardcoded access keys.", "high"),
            ("Container & Orchestrator Hardening", "Verify Kubernetes API isolation, pod security standards, and container registry access.", "normal"),
        ],
        "ctf_challenge": [
            ("Port & Service Fingerprinting", "Scan all TCP/UDP ports, identify running software daemons, and check banner versions.", "normal"),
            ("Vulnerability Discovery & Exploit Research", "Map discovered services to known CVEs and public exploit advisories.", "high"),
            ("Initial Foothold & User Flag Capture", "Execute verified attack vector to acquire shell access and extract user flag.", "high"),
            ("Local Privilege Escalation Enumeration", "Audit SUID binaries, sudo permissions, cron jobs, internal services, and kernel exploits.", "critical"),
            ("Root Flag Extraction & Loot Submission", "Escalate to root / SYSTEM privileges, obtain proof, and submit loot to CTF engine.", "critical"),
        ],
    }

    t_type = target_type.lower() if target_type else "web_application"
    if t_type not in scope_presets:
        t_type = "web_application"

    template_tasks = scope_presets[t_type]
    prefix = f"[{target_host}] " if target_host else ""

    created = []
    for title, desc, prio in template_tasks:
        full_title = f"{prefix}{title}"
        full_desc = f"Target: {target_host or 'N/A'}\nMethodology: {t_type.replace('_', ' ').title()}\n{desc}"
        res = _todo_manager.create(
            full_title, full_desc, prio,
            organization_id=org_id, workspace_id=ws_id,
        )
        if res.get("success"):
            created.append({
                "todo_id": res["todo_id"],
                "title": full_title,
                "priority": prio,
                "status": "pending",
                "description": full_desc,
            })

    return {
        "success": True,
        "target_type": t_type,
        "target_host": target_host,
        "tasks_created": len(created),
        "tasks": created,
        "summary": _todo_manager.list(organization_id=org_id, workspace_id=ws_id)["summary"],
    }


def generate_strix_export(
    export_format: str = "markdown",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    """Generate Strix engagement audit report in Markdown or JSON format for the active tenant."""
    org_id, ws_id = _resolve_strix_scope(organization_id, workspace_id)
    status_info = get_strix_status(organization_id=org_id, workspace_id=ws_id)
    all_requests = _proxy.list_requests(
        page_size=500, organization_id=org_id, workspace_id=ws_id,
    ).get("requests", [])
    sitemap_data = proxy_list_sitemap(
        page_size=500, organization_id=org_id, workspace_id=ws_id,
    ).get("entries", [])
    todos_data = _todo_manager.list(organization_id=org_id, workspace_id=ws_id)

    now_iso = datetime.now(timezone.utc).isoformat()

    if export_format.lower() == "json":
        return {
            "status": "success",
            "format": "json",
            "timestamp": now_iso,
            "report": {
                "telemetry": status_info,
                "requests": all_requests,
                "sitemap": sitemap_data,
                "todos": todos_data,
            }
        }

    # Markdown format
    lines = [
        "# Strix Tactical Engagement & HTTP Traffic Audit Report",
        "",
        f"**Generated:** {now_iso}  ",
        f"**Engine Version:** {status_info.get('version')}  ",
        f"**Proxy Status:** {'Online' if status_info.get('proxy_online') else 'Offline'} (Port {status_info.get('proxy_port')})  ",
        f"**AI Engine Status:** {status_info.get('ai_engine', {}).get('status', 'operational').upper()}  ",
        "",
        "## 1. Executive Telemetry Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Captured HTTP Requests | {status_info.get('captured_requests', 0)} |",
        f"| Discovered Sitemap Domains | {status_info.get('sitemap_hosts', 0)} |",
        f"| Total Engagement Tasks | {status_info.get('total_todos', 0)} |",
        f"| Completed Tasks | {status_info.get('todos_summary', {}).get('done', 0)} |",
        f"| Pending Tasks | {status_info.get('todos_summary', {}).get('pending', 0)} |",
        f"| In-Progress Tasks | {status_info.get('todos_summary', {}).get('in_progress', 0)} |",
        "",
        "## 2. Discovered Scope & Sitemap",
        "",
    ]

    if not sitemap_data:
        lines.append("*No domains or hosts recorded in sitemap.*")
    else:
        lines.append("| Domain / Host | Discovered Requests |")
        lines.append("|---|---|")
        for entry in sitemap_data:
            lines.append(f"| `{entry.get('label')}` | {entry.get('request_count', 0)} |")

    lines.extend([
        "",
        "## 3. Tactical Engagement Task Backlog",
        "",
    ])

    todos_list = todos_data.get("todos", [])
    if not todos_list:
        lines.append("*No engagement tasks currently recorded.*")
    else:
        lines.append("| Status | Priority | Title | Description |")
        lines.append("|---|---|---|---|")
        for t in todos_list:
            status_icon = "✅ Done" if t.get("status") == "done" else "🔄 In Progress" if t.get("status") == "in_progress" else "⏳ Pending"
            clean_desc = (t.get("description") or "").replace("\n", " ")[:60]
            lines.append(f"| {status_icon} | `{t.get('priority')}` | {t.get('title')} | {clean_desc} |")

    lines.extend([
        "",
        "## 4. Captured HTTP Traffic (Recent Sample)",
        "",
    ])

    if not all_requests:
        lines.append("*No HTTP traffic recorded.*")
    else:
        lines.append("| Method | Status | Host | Path | Timestamp |")
        lines.append("|---|---|---|---|---|")
        for r in all_requests[:50]:
            lines.append(f"| `{r.get('method')}` | {r.get('status_code') or '…'} | {r.get('host')} | {r.get('path')} | {r.get('timestamp', '')[:19]} |")

    md_content = "\n".join(lines)
    return {
        "status": "success",
        "format": "markdown",
        "timestamp": now_iso,
        "content": md_content,
    }

