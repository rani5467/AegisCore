import os
import io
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
from urllib.parse import urlparse
from collections import OrderedDict

_logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════
# Proxy Tool — Built-in HTTP proxy with request capture/replay
# ═══════════════════════════════════════════════════════════

class ProxyCapture:
    def __init__(self):
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        self._proxy_process: subprocess.Popen | None = None
        self._proxy_port = 48080

    def _ensure_proxy(self):
        if self._proxy_process and self._proxy_process.poll() is None:
            return True
        try:
            proxy_script = tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False)
            proxy_script.write(PROXY_SCRIPT)
            proxy_script.close()
            self._proxy_process = subprocess.Popen(
                [sys.executable, proxy_script.name, str(self._proxy_port)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(1)
            return True
        except Exception as e:
            _logger.warning(f"Proxy start failed: {e}")
            return False

    def capture_request(self, method: str, url: str, headers: dict, body: str, source: str = "manual"):
        req_id = str(uuid.uuid4())[:8]
        entry = {
            "id": req_id,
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
            self.requests.append(entry)
        return req_id

    def capture_response(self, req_id: str, status_code: int, headers: dict, body: str):
        with self._lock:
            for req in self.requests:
                if req["id"] == req_id:
                    req["response"] = {
                        "status_code": status_code,
                        "headers": headers,
                        "body": body,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    break

    def send_request(self, method: str, url: str, headers: dict = None, body: str = "", timeout: int = 30) -> dict:
        import asyncio
        from app.core.url_policy import fetch_with_policy, SSRFError
        if headers is None:
            headers = {}
        req_id = self.capture_request(method, url, headers, body, "send_request")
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
            self.capture_response(req_id, result["status"], result["headers"], resp_body)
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

    def list_requests(self, filter_str: str = None, page: int = 1, page_size: int = 50, sort_by: str = "timestamp", sort_order: str = "desc") -> dict:
        with self._lock:
            items = list(self.requests)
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

    def view_request(self, req_id: str, part: str = "request") -> dict:
        with self._lock:
            for r in self.requests:
                if r["id"] == req_id:
                    if part == "request":
                        return {"id": r["id"], "method": r["method"], "url": r["url"], "headers": r["headers"], "body": r["body"], "timestamp": r["timestamp"]}
                    elif part == "response" and r.get("response"):
                        return {"id": r["id"], "status_code": r["response"]["status_code"], "headers": r["response"]["headers"], "body": r["response"]["body"]}
                    return {"error": "Response not available"}
        return {"error": f"Request {req_id} not found"}

    def repeat_request(self, req_id: str, modifications: dict = None) -> dict:
        with self._lock:
            original = None
            for r in self.requests:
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
        return self.send_request(original["method"], url, headers, body)

    def clear_requests(self):
        with self._lock:
            self.requests.clear()
        return {"success": True, "message": "All captured requests cleared"}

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

def proxy_list_requests(filter_str: str = None, page: int = 1, page_size: int = 50, sort_by: str = "timestamp", sort_order: str = "desc") -> dict:
    return _proxy.list_requests(filter_str, page, page_size, sort_by, sort_order)

def proxy_view_request(req_id: str, part: str = "request") -> dict:
    return _proxy.view_request(req_id, part)

def proxy_send_request(method: str, url: str, headers: dict = None, body: str = "", timeout: int = 30) -> dict:
    return _proxy.send_request(method, url, headers, body, timeout)

def proxy_repeat_request(req_id: str, modifications: dict = None) -> dict:
    return _proxy.repeat_request(req_id, modifications)

def proxy_clear_requests() -> dict:
    return _proxy.clear_requests()

def proxy_list_sitemap(page: int = 1, page_size: int = 30) -> dict:
    with _proxy._lock:
        items = list(_proxy.requests)
    entries = {}
    for r in items:
        host = r.get("host", "unknown")
        if host not in entries:
            entries[host] = {"id": str(uuid.uuid4())[:8], "kind": "domain", "label": host, "hasDescendants": True, "request_count": 0}
        entries[host]["request_count"] += 1
    sorted_entries = sorted(entries.values(), key=lambda e: e["label"])
    total = len(sorted_entries)
    start = (page - 1) * page_size
    end = start + page_size
    return {"entries": sorted_entries[start:end], "page": page, "page_size": page_size, "total_count": total, "total_pages": max(1, (total + page_size - 1) // page_size)}

def proxy_view_sitemap_entry(entry_id: str) -> dict:
    with _proxy._lock:
        for r in _proxy.requests:
            host = r.get("host", "unknown")
            eid = str(uuid.uuid4())[:8]
            if eid == entry_id or host == entry_id:
                return {"entry": {"id": eid, "kind": "domain", "label": host, "requests": [{"method": r["method"], "path": r.get("path", "/"), "status": (r.get("response") or {}).get("status_code")} for r in _proxy.requests if r.get("host") == host]}}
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
        self._todos: dict[str, dict] = {}
        self._lock = threading.Lock()

    def create(self, title: str, description: str = None, priority: str = "normal") -> dict:
        if not title or not title.strip():
            return {"success": False, "error": "Title is required"}
        priority = priority.lower() if priority else "normal"
        if priority not in VALID_PRIORITIES:
            return {"success": False, "error": f"Invalid priority. Use: {', '.join(VALID_PRIORITIES)}"}
        todo_id = str(uuid.uuid4())[:8]
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._todos[todo_id] = {
                "title": title.strip(),
                "description": description.strip() if description else None,
                "priority": priority,
                "status": "pending",
                "created_at": now,
                "updated_at": now,
                "completed_at": None,
            }
        return {"success": True, "todo_id": todo_id, "title": title.strip(), "priority": priority}

    def list(self, status: str = None, priority: str = None) -> dict:
        with self._lock:
            items = []
            for tid, todo in self._todos.items():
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

    def update(self, todo_id: str, title: str = None, description: str = None, priority: str = None, status: str = None) -> dict:
        with self._lock:
            todo = self._todos.get(todo_id)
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

    def mark_done(self, todo_id: str) -> dict:
        return self.update(todo_id, status="done")

    def mark_pending(self, todo_id: str) -> dict:
        return self.update(todo_id, status="pending")

    def delete(self, todo_id: str) -> dict:
        with self._lock:
            if todo_id not in self._todos:
                return {"success": False, "error": f"Todo '{todo_id}' not found"}
            del self._todos[todo_id]
        return {"success": True, "todo_id": todo_id, "message": "Deleted"}


_todo_manager = TodoManager()

def todo_create(title: str, description: str = None, priority: str = "normal") -> dict:
    return _todo_manager.create(title, description, priority)

def todo_list(status: str = None, priority: str = None) -> dict:
    return _todo_manager.list(status, priority)

def todo_update(todo_id: str, title: str = None, description: str = None, priority: str = None, status: str = None) -> dict:
    return _todo_manager.update(todo_id, title, description, priority, status)

def todo_mark_done(todo_id: str) -> dict:
    return _todo_manager.mark_done(todo_id)

def todo_mark_pending(todo_id: str) -> dict:
    return _todo_manager.mark_pending(todo_id)

def todo_delete(todo_id: str) -> dict:
    return _todo_manager.delete(todo_id)
