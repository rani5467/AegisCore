import os
import json
import time
import signal
import logging
import threading
import subprocess
from collections import OrderedDict
from typing import Optional
from datetime import datetime, timezone

_logger = logging.getLogger(__name__)


# ── Tier 0: Service Process Gate (P0-2 Option C) ──

class ServiceProcessValidationError(ValueError):
    """Raised when a service daemon process launch fails pre-execution authorization checks."""
    pass


APPROVED_SERVICE_NAMES = {"browser_agent", "strix_proxy"}

APPROVED_BROWSER_EXECUTABLES = {
    "/usr/bin/chromium-browser",
    "/usr/bin/chromium",
    "/usr/bin/google-chrome-stable",
    "chromium-browser",
    "chromium",
    "google-chrome-stable",
}

FORBIDDEN_BROWSER_FLAGS = {
    "--disable-web-security",
    "--ignore-certificate-errors",
    "--remote-debugging-address=0.0.0.0",
}


def validate_service_process(service_name: str, executable: str, args: list[str]) -> bool:
    """Pre-execution gate for service daemon processes (BrowserAgent, StrixProxy).

    Enforces typed executable allowlisting, static flag checks, and fail-closed
    validation prior to any subprocess.Popen invocation.
    """
    if service_name not in APPROVED_SERVICE_NAMES:
        raise ServiceProcessValidationError(f"Unapproved service process name: {service_name}")

    if service_name == "browser_agent":
        exec_base = os.path.basename(executable or "")
        if executable not in APPROVED_BROWSER_EXECUTABLES and exec_base not in APPROVED_BROWSER_EXECUTABLES:
            raise ServiceProcessValidationError(f"Unapproved chromium executable: {executable}")

        arg_str = " ".join(args or [])
        for flag in FORBIDDEN_BROWSER_FLAGS:
            if flag in arg_str:
                raise ServiceProcessValidationError(f"Forbidden browser flag detected: {flag}")

        # Fail-closed safeguard: refuse disabled sandbox under root context
        is_root = False
        if hasattr(os, "geteuid"):
            is_root = (os.geteuid() == 0)
        elif hasattr(os, "getuid"):
            is_root = (os.getuid() == 0)
        disables_sandbox = "--no-sandbox" in arg_str or "--disable-setuid-sandbox" in arg_str
        if is_root and disables_sandbox:
            raise ServiceProcessValidationError(
                "Refusing to launch Chromium with disabled sandbox (--no-sandbox) in a root context (UID 0)."
            )

        if "--headless=new" not in arg_str and "--headless" not in arg_str:
            raise ServiceProcessValidationError("Browser process must run in headless mode")

        if "--remote-debugging-port=" not in arg_str:
            raise ServiceProcessValidationError("Browser process missing DevTools port flag")

        return True

    elif service_name == "strix_proxy":
        exec_base = os.path.basename(executable or "")
        if "python" not in exec_base.lower():
            raise ServiceProcessValidationError(f"Strix proxy must execute via python interpreter, got: {executable}")

        if not args or len(args) < 2:
            raise ServiceProcessValidationError("Strix proxy missing script / port args")

        script_path = str(args[0])
        port_str = str(args[1])

        if not script_path.endswith(".py"):
            raise ServiceProcessValidationError(f"Strix proxy script must be a .py file, got: {script_path}")

        try:
            port = int(port_str)
            if port <= 0 or port > 65535:
                raise ValueError()
        except ValueError:
            raise ServiceProcessValidationError(f"Invalid Strix proxy port: {port_str}")

        return True

    raise ServiceProcessValidationError(f"No validator rule defined for service: {service_name}")


# ── Tier 1: Basic Process Registry (strictly tenant-owned) ──

_SYSTEM_ORG = "__system__"
_SYSTEM_WS = "__internal__"

_active_processes: dict = {}
_registry_lock = threading.Lock()


def _resolve_process_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    *,
    allow_system_internal: bool = False,
) -> tuple[str, str]:
    """Resolve and validate (organization_id, workspace_id) ownership for ProcessManager.

    - Active TenantContext (if present) must be valid and match any explicit selectors.
    - Verified internal callers outside a request ContextVar may supply both selectors explicitly.
    - System/boot helpers with allow_system_internal=True bind to an internal-only bucket
      never readable or controllable by any workspace.
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is not None:
        ctx = get_current_tenant_context()
        if ctx is None or not getattr(ctx, "is_valid", False):
            raise ValueError("TENANT_CONTEXT_EXPIRED: Active validated TenantContext required for ProcessManager")
        ctx_org = str(getattr(ctx, "organization_id", "") or "").strip()
        ctx_ws = str(getattr(ctx, "workspace_id", "") or "").strip()
        if not ctx_org:
            raise ValueError("TENANT_ORGANIZATION_REQUIRED: Active organization_id required for ProcessManager")
        if not ctx_ws:
            raise ValueError("TENANT_WORKSPACE_REQUIRED: Active workspace_id required for ProcessManager")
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

    if allow_system_internal and organization_id is None and workspace_id is None:
        return _SYSTEM_ORG, _SYSTEM_WS

    raise ValueError("TENANT_CONTEXT_REQUIRED: Valid TenantContext or explicit (organization_id, workspace_id) required")


def _is_owned_by_tenant(entry: Optional[dict], org_id: str, ws_id: str) -> bool:
    return (
        entry is not None
        and entry.get("organization_id") == org_id
        and entry.get("workspace_id") == ws_id
    )


def register_process(
    pid: int,
    command: str,
    process_obj: subprocess.Popen = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    org_id, ws_id = _resolve_process_scope(
        organization_id, workspace_id, allow_system_internal=True
    )
    with _registry_lock:
        entry = {
            "pid": pid,
            "organization_id": org_id,
            "workspace_id": ws_id,
            "command": command,
            "start_time": datetime.now(timezone.utc).isoformat(),
            "status": "running",
            "progress": 0.0,
            "last_output": "",
            "bytes_processed": 0,
            "runtime_seconds": 0,
            "eta_seconds": None,
        }
        if process_obj:
            entry["process_obj"] = process_obj
        _active_processes[pid] = entry
        return _strip_entry(entry)


def update_process_progress(
    pid: int,
    progress: float = None,
    last_output: str = None,
    bytes_processed: int = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    org_id, ws_id = _resolve_process_scope(
        organization_id, workspace_id, allow_system_internal=True
    )
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not _is_owned_by_tenant(entry, org_id, ws_id):
            return None
        if progress is not None:
            entry["progress"] = progress
        if last_output is not None:
            entry["last_output"] = last_output[-500:]
        if bytes_processed is not None:
            entry["bytes_processed"] = bytes_processed
        elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(entry["start_time"])).total_seconds()
        entry["runtime_seconds"] = round(elapsed, 1)
        if entry["progress"] > 0:
            entry["eta_seconds"] = round(elapsed / entry["progress"] - elapsed, 1)
        return _strip_entry(entry)


def terminate_process(
    pid: int,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not _is_owned_by_tenant(entry, org_id, ws_id):
            return {"error": f"Process {pid} not found"}
        entry["status"] = "terminating"
    try:
        proc = entry.get("process_obj")
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                proc.kill()
        else:
            os.kill(pid, signal.SIGTERM)
            time.sleep(1)
            try:
                os.kill(pid, 0)
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        with _registry_lock:
            entry["status"] = "terminated"
            entry["progress"] = 1.0
        return _strip_entry(entry)
    except Exception as e:
        _logger.error(f"Failed to terminate PID {pid}: {e}")
        return {"error": str(e)}


def cleanup_process(
    pid: Optional[int],
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    if pid is None:
        return
    org_id, ws_id = _resolve_process_scope(
        organization_id, workspace_id, allow_system_internal=True
    )
    with _registry_lock:
        entry = _active_processes.get(pid)
        if _is_owned_by_tenant(entry, org_id, ws_id):
            _active_processes.pop(pid, None)


def get_process_status(
    pid: int,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Optional[dict]:
    org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not _is_owned_by_tenant(entry, org_id, ws_id):
            return None
        if "process_obj" in entry:
            proc = entry["process_obj"]
            poll = proc.poll()
            if poll is not None and entry["status"] == "running":
                entry["status"] = "completed" if poll == 0 else "failed"
                entry["progress"] = 1.0
                entry["exit_code"] = poll
        elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(entry["start_time"])).total_seconds()
        entry["runtime_seconds"] = round(elapsed, 1)
        return _strip_entry(entry)


def list_active_processes(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> list:
    org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
    with _registry_lock:
        results = []
        for pid, entry in list(_active_processes.items()):
            if not _is_owned_by_tenant(entry, org_id, ws_id):
                continue
            if "process_obj" in entry:
                proc = entry["process_obj"]
                poll = proc.poll()
                if poll is not None and entry["status"] == "running":
                    entry["status"] = "completed" if poll == 0 else "failed"
                    entry["progress"] = 1.0
                    entry["exit_code"] = poll
            elapsed = (datetime.now(timezone.utc) - datetime.fromisoformat(entry["start_time"])).total_seconds()
            entry["runtime_seconds"] = round(elapsed, 1)
            results.append(_strip_entry(entry))
        return results


def _registry_member(
    pid: int,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Optional[dict]:
    """D-9 guard: signals may only target managed processes owned by the active tenant."""
    org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not _is_owned_by_tenant(entry, org_id, ws_id):
            return None
        return entry


def pause_process(
    pid: int,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    entry = _registry_member(pid, organization_id=organization_id, workspace_id=workspace_id)
    if not entry:
        return {"error": f"Process {pid} is not a managed process"}
    try:
        os.kill(pid, signal.SIGSTOP)
        with _registry_lock:
            entry["status"] = "paused"
        return {"success": True, "pid": pid, "status": "paused"}
    except Exception as e:
        return {"error": str(e)}


def resume_process(
    pid: int,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    entry = _registry_member(pid, organization_id=organization_id, workspace_id=workspace_id)
    if not entry:
        return {"error": f"Process {pid} is not a managed process"}
    try:
        os.kill(pid, signal.SIGCONT)
        with _registry_lock:
            entry["status"] = "running"
        return {"success": True, "pid": pid, "status": "running"}
    except Exception as e:
        return {"error": str(e)}


def _strip_entry(entry: dict) -> dict:
    return {k: v for k, v in entry.items() if k != "process_obj"}


def get_dashboard(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    procs = list_active_processes(organization_id=organization_id, workspace_id=workspace_id)
    total = len(procs)
    running = sum(1 for p in procs if p["status"] == "running")
    paused = sum(1 for p in procs if p["status"] == "paused")
    completed = sum(1 for p in procs if p["status"] in ("completed", "terminated"))
    failed = sum(1 for p in procs if p["status"] == "failed")
    avg_progress = round(sum(p["progress"] for p in procs) / total, 2) if total > 0 else 0
    return {
        "total": total,
        "running": running,
        "paused": paused,
        "completed": completed,
        "failed": failed,
        "avg_progress": avg_progress,
        "processes": procs,
    }


# ── Tier 2: Resource Monitor ──

class ResourceMonitor:
    def __init__(self, history_size: int = 60):
        self.history_size = history_size
        self.history: list = []
        self._lock = threading.Lock()

    def sample(self) -> dict:
        try:
            import psutil
            cpu = psutil.cpu_percent(interval=0.1)
            mem = psutil.virtual_memory()
            disk = psutil.disk_usage("/")
            net = psutil.net_io_counters()
            pids = len(psutil.pids())
            sample = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "cpu_percent": cpu,
                "memory_percent": mem.percent,
                "memory_used_gb": round(mem.used / (1024**3), 2),
                "memory_total_gb": round(mem.total / (1024**3), 2),
                "disk_percent": disk.percent,
                "disk_used_gb": round(disk.used / (1024**3), 2),
                "disk_total_gb": round(disk.total / (1024**3), 2),
                "net_bytes_sent_mb": round(net.bytes_sent / (1024**2), 2),
                "net_bytes_recv_mb": round(net.bytes_recv / (1024**2), 2),
                "total_processes": pids,
            }
        except ImportError:
            sample = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "cpu_percent": 0,
                "memory_percent": 0,
                "memory_used_gb": 0,
                "memory_total_gb": 0,
                "disk_percent": 0,
                "disk_used_gb": 0,
                "disk_total_gb": 0,
                "net_bytes_sent_mb": 0,
                "net_bytes_recv_mb": 0,
                "total_processes": 0,
                "note": "psutil not installed",
            }
        with self._lock:
            self.history.append(sample)
            if len(self.history) > self.history_size:
                self.history = self.history[-self.history_size:]
        return sample

    def get_current_usage(self) -> dict:
        return self.sample()

    def get_process_usage(
        self,
        pid: int,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        # D-9 guard: usage introspection is limited to managed processes owned by the active tenant.
        org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
        with _registry_lock:
            entry = _active_processes.get(pid)
            if not _is_owned_by_tenant(entry, org_id, ws_id):
                return {"pid": pid, "error": "Not a managed process"}
        try:
            import psutil
            p = psutil.Process(pid)
            with p.oneshot():
                return {
                    "pid": pid,
                    "cpu_percent": p.cpu_percent(interval=0.1),
                    "memory_percent": p.memory_percent(),
                    "memory_rss_mb": round(p.memory_info().rss / (1024**2), 2),
                    "num_threads": p.num_threads(),
                    "status": p.status(),
                    "create_time": datetime.fromtimestamp(p.create_time(), tz=timezone.utc).isoformat(),
                }
        except (ImportError, psutil.NoSuchProcess, psutil.AccessDenied):
            return {"pid": pid, "error": "Cannot access process info"}
        except Exception as e:
            return {"pid": pid, "error": str(e)}

    def get_history(self) -> list:
        with self._lock:
            return list(self.history)


_resource_monitor = ResourceMonitor()


# ── Tier 3: Advanced Cache (partitioned strictly per (organization_id, workspace_id)) ──

class AdvancedCache:
    def __init__(self, max_size: int = 100, default_ttl: int = 300):
        self.max_size = max_size
        self.default_ttl = default_ttl
        self._caches: dict[tuple[str, str], OrderedDict] = {}
        self._stats_by_tenant: dict[tuple[str, str], dict[str, int]] = {}
        self._lock = threading.Lock()

    def _bucket(self, org_id: str, ws_id: str) -> tuple[OrderedDict, dict[str, int]]:
        tkey = (org_id, ws_id)
        if tkey not in self._caches:
            self._caches[tkey] = OrderedDict()
        if tkey not in self._stats_by_tenant:
            self._stats_by_tenant[tkey] = {"hits": 0, "misses": 0}
        return self._caches[tkey], self._stats_by_tenant[tkey]

    def get(
        self,
        key: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> Optional[str]:
        org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
        with self._lock:
            cache, st = self._bucket(org_id, ws_id)
            if key not in cache:
                st["misses"] += 1
                return None
            entry = cache[key]
            if time.time() - entry["time"] > entry["ttl"]:
                cache.pop(key)
                st["misses"] += 1
                return None
            st["hits"] += 1
            cache.move_to_end(key)
            return entry["value"]

    def set(
        self,
        key: str,
        value: str,
        ttl: int = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ):
        org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
        with self._lock:
            cache, _ = self._bucket(org_id, ws_id)
            cache[key] = {
                "value": value,
                "time": time.time(),
                "ttl": ttl or self.default_ttl,
            }
            cache.move_to_end(key)
            while len(cache) > self.max_size:
                cache.popitem(last=False)

    def clear(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ):
        org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
        with self._lock:
            tkey = (org_id, ws_id)
            self._caches.pop(tkey, None)
            self._stats_by_tenant.pop(tkey, None)

    def stats(
        self,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> dict:
        org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
        with self._lock:
            cache, st = self._bucket(org_id, ws_id)
            hits = st["hits"]
            misses = st["misses"]
            total = hits + misses
            return {
                "size": len(cache),
                "max_size": self.max_size,
                "hits": hits,
                "misses": misses,
                "hit_ratio": round(hits / total, 3) if total > 0 else 0,
            }


_advanced_cache = AdvancedCache()


# ── Tier 4: Process Pool (Auto-Scaling Thread Pool) ──

class ProcessPool:
    def __init__(self, min_workers: int = 2, max_workers: int = 20):
        self.min_workers = min_workers
        self.max_workers = max_workers
        self._workers: list[threading.Thread] = []
        self._task_queue: queue.Queue = queue.Queue()
        self._results: dict = {}
        self._active_tasks = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._auto_scaling = True
        self._cpu_high = 85
        self._mem_high = 90
        self._cpu_low = 60
        self._mem_low = 70
        self._scale_threshold = 0.8
        self._monitor_thread = threading.Thread(target=self._monitor_system, daemon=True)
        self._monitor_thread.start()

    def submit_task(
        self,
        command: str,
        task_id: str = None,
        use_cache: bool = True,
        timeout: int = None,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> str:
        import uuid
        org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
        tid = task_id or str(uuid.uuid4())
        if use_cache:
            cached = _advanced_cache.get(command, organization_id=org_id, workspace_id=ws_id)
            if cached is not None:
                with self._lock:
                    self._results[tid] = {
                        "organization_id": org_id,
                        "workspace_id": ws_id,
                        "status": "completed",
                        "output": cached,
                        "cached": True,
                    }
                return tid
        self._task_queue.put((tid, command, timeout, org_id, ws_id))
        self._scale_if_needed()
        return tid

    def get_task_result(
        self,
        task_id: str,
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
    ) -> Optional[dict]:
        org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
        with self._lock:
            res = self._results.get(task_id)
            if not _is_owned_by_tenant(res, org_id, ws_id):
                return None
            return dict(res)

    def get_pool_stats(self) -> dict:
        with self._lock:
            return {
                "active_workers": len(self._workers),
                "min_workers": self.min_workers,
                "max_workers": self.max_workers,
                "active_tasks": self._active_tasks,
                "queue_size": self._task_queue.qsize(),
                "auto_scaling": self._auto_scaling,
                "cpu_threshold_high": self._cpu_high,
                "mem_threshold_high": self._mem_high,
            }

    def _worker_thread(self):
        while not self._stop.is_set():
            try:
                tid, command, timeout, org_id, ws_id = self._task_queue.get(timeout=1)
            except queue.Empty:
                continue
            with self._lock:
                self._active_tasks += 1
            try:
                # Phase 1.3 hardening: background ProcessPool raw-command
                # execution is unconditionally disabled and can never be
                # unlocked via unrestricted mode or skip_hitl=True.
                output = "[DENIED] process pool execution disabled by security policy"
                exit_code = -1
                pid = None

                cleanup_process(pid, organization_id=org_id, workspace_id=ws_id)
                if exit_code == 0:
                    _advanced_cache.set(command, output, organization_id=org_id, workspace_id=ws_id)
                with self._lock:
                    self._results[tid] = {
                        "organization_id": org_id,
                        "workspace_id": ws_id,
                        "status": "completed" if exit_code == 0 else "failed",
                        "output": output,
                        "exit_code": exit_code,
                        "cached": False,
                    }
            except Exception as e:
                with self._lock:
                    self._results[tid] = {
                        "organization_id": org_id,
                        "workspace_id": ws_id,
                        "status": "failed",
                        "error": str(e),
                    }
            finally:
                with self._lock:
                    self._active_tasks -= 1

    def _scale_if_needed(self):
        with self._lock:
            qsize = self._task_queue.qsize()
            active = self._active_tasks
            workers = len(self._workers)
            if workers == 0:
                self._start_worker()
                return
            load_ratio = (active + qsize) / workers if workers > 0 else 1
            if load_ratio > self._scale_threshold and workers < self.max_workers:
                self._start_worker()
            elif load_ratio < 0.3 and workers > self.min_workers:
                pass

    def _start_worker(self):
        t = threading.Thread(target=self._worker_thread, daemon=True)
        t.start()
        self._workers.append(t)

    def _monitor_system(self):
        while not self._stop.is_set():
            time.sleep(15)
            if not self._auto_scaling:
                continue
            try:
                import psutil
                cpu = psutil.cpu_percent(interval=0.1)
                mem = psutil.virtual_memory().percent
                with self._lock:
                    if cpu > self._cpu_high or mem > self._mem_high:
                        while len(self._workers) > self.min_workers:
                            self._workers.pop()
                    elif cpu < self._cpu_low and mem < self._mem_low and self._task_queue.qsize() > 0:
                        if len(self._workers) < self.max_workers:
                            self._start_worker()
            except ImportError:
                pass
            except Exception as e:
                _logger.warning(f"Monitor error: {e}")


import queue

_process_pool = ProcessPool()


# ── Public API Functions ──

def execute_command_async(
    command: str,
    task_id: str = None,
    use_cache: bool = True,
    timeout: int = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> str:
    tid = _process_pool.submit_task(
        command, task_id, use_cache, timeout,
        organization_id=organization_id, workspace_id=workspace_id,
    )
    return tid


def get_async_task_result(
    task_id: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Optional[dict]:
    return _process_pool.get_task_result(
        task_id, organization_id=organization_id, workspace_id=workspace_id
    )


def get_pool_stats() -> dict:
    return _process_pool.get_pool_stats()


def get_cache_stats(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    return _advanced_cache.stats(organization_id=organization_id, workspace_id=workspace_id)


def clear_process_cache(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    _advanced_cache.clear(organization_id=organization_id, workspace_id=workspace_id)
    return {"success": True}


def get_resource_usage(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    sample = _resource_monitor.get_current_usage()
    proc_count = len(list_active_processes(organization_id=organization_id, workspace_id=workspace_id))
    sample["tracked_processes"] = proc_count
    return sample


def get_performance_dashboard(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
    procs = list_active_processes(organization_id=org_id, workspace_id=ws_id)
    total = len(procs)
    completed = sum(1 for p in procs if p["status"] == "completed")
    failed = sum(1 for p in procs if p["status"] == "failed")
    success_rate = round(completed / (completed + failed) * 100, 1) if (completed + failed) > 0 else 0
    runtimes = [p["runtime_seconds"] for p in procs if p["runtime_seconds"]]
    avg_time = round(sum(runtimes) / len(runtimes), 1) if runtimes else 0
    usage = get_resource_usage(organization_id=org_id, workspace_id=ws_id)
    pool_stats = get_pool_stats()
    cache_stats = get_cache_stats(organization_id=org_id, workspace_id=ws_id)
    system_health = "healthy"
    if usage.get("cpu_percent", 0) > 85 or usage.get("memory_percent", 0) > 90:
        system_health = "critical"
    elif usage.get("cpu_percent", 0) > 70 or usage.get("memory_percent", 0) > 80:
        system_health = "warning"
    return {
        "total_processes": total,
        "completed": completed,
        "failed": failed,
        "success_rate": success_rate,
        "avg_execution_time_s": avg_time,
        "system_health": system_health,
        "pool": pool_stats,
        "cache": cache_stats,
        "resource_usage": usage,
    }


def terminate_process_gracefully(
    pid: int,
    timeout: int = 30,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not _is_owned_by_tenant(entry, org_id, ws_id):
            return {"error": f"Process {pid} not found"}
    try:
        proc = entry.get("process_obj")
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
            with _registry_lock:
                if _is_owned_by_tenant(_active_processes.get(pid), org_id, ws_id):
                    _active_processes[pid]["status"] = "terminated"
                    _active_processes[pid]["progress"] = 1.0
            return {"success": True, "pid": pid, "status": "terminated"}
        else:
            return terminate_process(pid, organization_id=org_id, workspace_id=ws_id)
    except Exception as e:
        return {"error": str(e)}


def configure_auto_scaling(enabled: bool = None, cpu_high: int = None, mem_high: int = None, cpu_low: int = None, mem_low: int = None) -> dict:
    with _process_pool._lock:
        if enabled is not None:
            _process_pool._auto_scaling = enabled
        if cpu_high is not None:
            _process_pool._cpu_high = cpu_high
        if mem_high is not None:
            _process_pool._mem_high = mem_high
        if cpu_low is not None:
            _process_pool._cpu_low = cpu_low
        if mem_low is not None:
            _process_pool._mem_low = mem_low
        return {
            "auto_scaling": _process_pool._auto_scaling,
            "cpu_high": _process_pool._cpu_high,
            "mem_high": _process_pool._mem_high,
            "cpu_low": _process_pool._cpu_low,
            "mem_low": _process_pool._mem_low,
        }


def manual_scale_pool(count: int) -> dict:
    with _process_pool._lock:
        current = len(_process_pool._workers)
        target = current + count
        if target < _process_pool.min_workers:
            target = _process_pool.min_workers
        if target > _process_pool.max_workers:
            target = _process_pool.max_workers
        delta = target - current
        if delta > 0:
            for _ in range(delta):
                _process_pool._start_worker()
        else:
            for _ in range(-delta):
                if _process_pool._workers:
                    _process_pool._workers.pop()
        return {"previous_workers": current, "current_workers": target, "delta": delta}


def health_check(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    org_id, ws_id = _resolve_process_scope(organization_id, workspace_id)
    procs = list_active_processes(organization_id=org_id, workspace_id=ws_id)
    total = len(procs)
    running = sum(1 for p in procs if p["status"] == "running")
    failed = sum(1 for p in procs if p["status"] == "failed")
    usage = get_resource_usage(organization_id=org_id, workspace_id=ws_id)
    score = 100
    issues = []
    if failed > 0:
        score -= failed * 10
        issues.append(f"{failed} failed processes")
    if usage.get("cpu_percent", 0) > 80:
        score -= 15
        issues.append("CPU usage above 80%")
    if usage.get("memory_percent", 0) > 85:
        score -= 20
        issues.append("Memory usage above 85%")
    if usage.get("disk_percent", 0) > 90:
        score -= 15
        issues.append("Disk usage above 90%")
    pool_stats = get_pool_stats()
    if pool_stats.get("queue_size", 0) > 20:
        score -= 10
        issues.append("Task queue backlogged")
    score = max(0, score)
    if score >= 90:
        status = "excellent"
    elif score >= 70:
        status = "good"
    elif score >= 50:
        status = "fair"
    elif score >= 30:
        status = "poor"
    else:
        status = "critical"
    recommendations = []
    if "CPU" in str(issues):
        recommendations.append("Reduce concurrent task count or increase pool workers")
    if "Memory" in str(issues):
        recommendations.append("Close unused applications or increase swap")
    if "Disk" in str(issues):
        recommendations.append("Clean up temporary files and old data")
    if running == 0 and total > 0:
        recommendations.append("No running processes — consider submitting new tasks")
    return {
        "score": score,
        "status": status,
        "issues": issues,
        "recommendations": recommendations,
        "total_processes": total,
        "running": running,
    }
