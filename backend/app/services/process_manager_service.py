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

# ── Tier 1: Basic Process Registry ──

_active_processes: dict = {}
_registry_lock = threading.Lock()


def register_process(pid: int, command: str, process_obj: subprocess.Popen = None) -> dict:
    with _registry_lock:
        entry = {
            "pid": pid,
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
        return {k: v for k, v in entry.items() if k != "process_obj"}


def update_process_progress(pid: int, progress: float = None, last_output: str = None, bytes_processed: int = None):
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not entry:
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


def terminate_process(pid: int) -> dict:
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not entry:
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


def cleanup_process(pid: int):
    with _registry_lock:
        _active_processes.pop(pid, None)


def get_process_status(pid: int) -> Optional[dict]:
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not entry:
            return None
        if "process_obj" in entry:
            proc = entry["process_obj"]
            poll = proc.poll()
            if poll is not None and entry["status"] == "running":
                entry["status"] = "completed" if poll == 0 else "failed"
                entry["progress"] = 1.0
                entry["exit_code"] = poll
        return _strip_entry(entry)


def list_active_processes() -> list:
    with _registry_lock:
        results = []
        for pid, entry in list(_active_processes.items()):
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


def _registry_member(pid: int) -> Optional[dict]:
    """D-9 guard: signals may only target processes THIS service spawned.
    Arbitrary-PID SIGSTOP/SIGCONT was a one-request DoS primitive against
    any process owned by the service user (including PID 1)."""
    with _registry_lock:
        return _active_processes.get(pid)


def pause_process(pid: int) -> dict:
    entry = _registry_member(pid)
    if not entry:
        return {"error": f"Process {pid} is not a managed process"}
    try:
        os.kill(pid, signal.SIGSTOP)
        with _registry_lock:
            entry["status"] = "paused"
        return {"success": True, "pid": pid, "status": "paused"}
    except Exception as e:
        return {"error": str(e)}


def resume_process(pid: int) -> dict:
    entry = _registry_member(pid)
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


def get_dashboard() -> dict:
    procs = list_active_processes()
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

    def get_process_usage(self, pid: int) -> dict:
        # D-9 guard: usage introspection is limited to managed processes —
        # psutil on an arbitrary PID leaks system activity to any caller.
        if pid not in _active_processes:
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


# ── Tier 3: Advanced Cache ──

class AdvancedCache:
    def __init__(self, max_size: int = 100, default_ttl: int = 300):
        self.max_size = max_size
        self.default_ttl = default_ttl
        self._cache: OrderedDict = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            if key not in self._cache:
                self._misses += 1
                return None
            entry = self._cache[key]
            if time.time() - entry["time"] > entry["ttl"]:
                self._cache.pop(key)
                self._misses += 1
                return None
            self._hits += 1
            self._cache.move_to_end(key)
            return entry["value"]

    def set(self, key: str, value: str, ttl: int = None):
        with self._lock:
            self._cache[key] = {
                "value": value,
                "time": time.time(),
                "ttl": ttl or self.default_ttl,
            }
            self._cache.move_to_end(key)
            while len(self._cache) > self.max_size:
                self._cache.popitem(last=False)

    def clear(self):
        with self._lock:
            self._cache.clear()
            self._hits = 0
            self._misses = 0

    def stats(self) -> dict:
        with self._lock:
            total = self._hits + self._misses
            return {
                "size": len(self._cache),
                "max_size": self.max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_ratio": round(self._hits / total, 3) if total > 0 else 0,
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

    def submit_task(self, command: str, task_id: str = None, use_cache: bool = True, timeout: int = None) -> str:
        import uuid
        tid = task_id or str(uuid.uuid4())
        if use_cache:
            cached = _advanced_cache.get(command)
            if cached is not None:
                self._results[tid] = {"status": "completed", "output": cached, "cached": True}
                return tid
        self._task_queue.put((tid, command, timeout))
        self._scale_if_needed()
        return tid

    def get_task_result(self, task_id: str) -> Optional[dict]:
        return self._results.get(task_id)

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
                tid, command, timeout = self._task_queue.get(timeout=1)
            except queue.Empty:
                continue
            with self._lock:
                self._active_tasks += 1
            try:
                # P1-I: the old shell=True worker is a forbidden dangerous sink.
                # Execute argv-form only, and refuse when the platform gate is
                # enforcing (HEXSTRIKE_UNRESTRICTED_MODE off). This endpoint
                # (/process/execute-async) is already 410'd; this is defense in
                # depth for any future submitter.
                from app.core import config as _cfg
                if not getattr(_cfg, "HEXSTRIKE_UNRESTRICTED_MODE", False):
                    output = "[DENIED] process pool execution disabled by security policy"
                    exit_code = -1
                    pid = None
                else:
                    import shlex as _shlex
                    argv = _shlex.split(command)
                    process = subprocess.Popen(
                        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        preexec_fn=os.setsid
                    )
                    pid = process.pid
                    register_process(pid, command, process)
                    try:
                        stdout, stderr = process.communicate(timeout=timeout)
                        output = stdout.decode(errors="replace") + stderr.decode(errors="replace")
                        exit_code = process.returncode
                    except subprocess.TimeoutExpired:
                        os.killpg(os.getpgid(pid), signal.SIGKILL)
                        output = f"[TIMEOUT] Command exceeded {timeout}s"
                        exit_code = -1
                cleanup_process(pid)
                if exit_code == 0:
                    _advanced_cache.set(command, output)
                self._results[tid] = {
                    "status": "completed" if exit_code == 0 else "failed",
                    "output": output,
                    "exit_code": exit_code,
                    "cached": False,
                }
            except Exception as e:
                self._results[tid] = {"status": "failed", "error": str(e)}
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

def execute_command_async(command: str, task_id: str = None, use_cache: bool = True, timeout: int = None) -> str:
    tid = _process_pool.submit_task(command, task_id, use_cache, timeout)
    return tid


def get_async_task_result(task_id: str) -> Optional[dict]:
    return _process_pool.get_task_result(task_id)


def get_pool_stats() -> dict:
    return _process_pool.get_pool_stats()


def get_cache_stats() -> dict:
    return _advanced_cache.stats()


def clear_process_cache():
    _advanced_cache.clear()
    return {"success": True}


def get_resource_usage() -> dict:
    sample = _resource_monitor.get_current_usage()
    proc_count = len(list_active_processes())
    sample["tracked_processes"] = proc_count
    return sample


def get_performance_dashboard() -> dict:
    procs = list_active_processes()
    total = len(procs)
    completed = sum(1 for p in procs if p["status"] == "completed")
    failed = sum(1 for p in procs if p["status"] == "failed")
    success_rate = round(completed / (completed + failed) * 100, 1) if (completed + failed) > 0 else 0
    runtimes = [p["runtime_seconds"] for p in procs if p["runtime_seconds"]]
    avg_time = round(sum(runtimes) / len(runtimes), 1) if runtimes else 0
    usage = get_resource_usage()
    pool_stats = get_pool_stats()
    cache_stats = get_cache_stats()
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


def terminate_process_gracefully(pid: int, timeout: int = 30) -> dict:
    with _registry_lock:
        entry = _active_processes.get(pid)
        if not entry:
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
                if pid in _active_processes:
                    _active_processes[pid]["status"] = "terminated"
                    _active_processes[pid]["progress"] = 1.0
            return {"success": True, "pid": pid, "status": "terminated"}
        else:
            return terminate_process(pid)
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


def health_check() -> dict:
    procs = list_active_processes()
    total = len(procs)
    running = sum(1 for p in procs if p["status"] == "running")
    failed = sum(1 for p in procs if p["status"] == "failed")
    usage = get_resource_usage()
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
