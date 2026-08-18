import json
import os
import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional, Callable, Awaitable

_logger = logging.getLogger(__name__)

SCHEDULE_DB = os.path.join(os.path.dirname(__file__), "..", "..", "..", "schedules.json")


class WorkflowStep:
    def __init__(self, name: str, tool: str, params: dict, depends_on: list[str] | None = None):
        self.name = name
        self.tool = tool
        self.params = params
        self.depends_on = depends_on or []


class Workflow:
    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self.steps: list[WorkflowStep] = []

    def add_step(self, step: WorkflowStep):
        self.steps.append(step)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "steps": [{"name": s.name, "tool": s.tool, "params": s.params, "depends_on": s.depends_on} for s in self.steps],
        }


class WorkflowEngine:
    def __init__(self):
        self.workflows: dict[str, Workflow] = {}
        self.build_defaults()

    def build_defaults(self):
        recon = Workflow("full_recon", "Full reconnaissance: subdomain discovery, port scan, HTTP probe, technology detection")
        recon.add_step(WorkflowStep("subfinder", "run_subfinder", {"domain": ""}))
        recon.add_step(WorkflowStep("httpx", "run_httpx", {"target": ""}))
        recon.add_step(WorkflowStep("nmap", "run_nmap", {"target": ""}))
        recon.add_step(WorkflowStep("gobuster", "run_gobuster", {"target": ""}))
        self.workflows["full_recon"] = recon

        web_scan = Workflow("web_vuln_scan", "Web vulnerability scan: nuclei, nikto, waf detection, XSS scan")
        web_scan.add_step(WorkflowStep("httpx", "run_httpx", {"target": ""}))
        web_scan.add_step(WorkflowStep("wafw00f", "run_wafw00f", {"target": ""}))
        web_scan.add_step(WorkflowStep("nuclei", "run_nuclei", {"target": ""}))
        web_scan.add_step(WorkflowStep("nikto", "run_nikto", {"target": ""}))
        self.workflows["web_vuln_scan"] = web_scan

        full_pentest = Workflow("full_pentest", "Complete penetration test: recon → vuln scan → exploitation → post-exploitation")
        full_pentest.add_step(WorkflowStep("recon", "run_nmap", {"target": ""}))
        full_pentest.add_step(WorkflowStep("web_scan", "run_nuclei", {"target": ""}))
        full_pentest.add_step(WorkflowStep("exploit_search", "run_searchsploit", {"query": ""}))
        self.workflows["full_pentest"] = full_pentest

        pe_scan = Workflow("linux_pe", "Linux privilege escalation sweep: SUID, kernel, cron, writable files")
        pe_scan.add_step(WorkflowStep("suid", "run_linux_pe_suid", {}))
        pe_scan.add_step(WorkflowStep("kernel", "run_linux_pe_kernel", {}))
        pe_scan.add_step(WorkflowStep("cron", "run_linux_pe_cron", {}))
        self.workflows["linux_pe"] = pe_scan

    def get_workflow(self, name: str) -> dict | None:
        wf = self.workflows.get(name)
        return wf.to_dict() if wf else None

    def list_workflows(self) -> list[dict]:
        return [w.to_dict() for w in self.workflows.values()]

    def create_custom(self, name: str, description: str, steps_json: str) -> dict:
        try:
            steps_data = json.loads(steps_json) if isinstance(steps_json, str) else steps_json
        except json.JSONDecodeError:
            return {"error": "Invalid steps JSON"}
        wf = Workflow(name, description)
        for s in steps_data:
            wf.add_step(WorkflowStep(s.get("name", "step"), s.get("tool", "run_command"), s.get("params", {}), s.get("depends_on", [])))
        self.workflows[name] = wf
        return wf.to_dict()


class TaskScheduler:
    def __init__(self):
        self.tasks: list[dict] = []
        self._load()

    def _load(self):
        if os.path.exists(SCHEDULE_DB):
            try:
                with open(SCHEDULE_DB) as f:
                    self.tasks = json.load(f)
            except Exception:
                self.tasks = []

    def _save(self):
        os.makedirs(os.path.dirname(SCHEDULE_DB), exist_ok=True)
        with open(SCHEDULE_DB, "w") as f:
            json.dump(self.tasks, f, indent=2)

    def add_task(self, name: str, workflow: str, schedule: str = "manual", target: str = "") -> dict:
        task = {
            "id": f"task_{len(self.tasks) + 1}",
            "name": name,
            "workflow": workflow,
            "schedule": schedule,
            "target": target,
            "status": "idle",
            "last_run": None,
            "created": datetime.now(timezone.utc).isoformat(),
        }
        self.tasks.append(task)
        self._save()
        return task

    def remove_task(self, task_id: str) -> bool:
        self.tasks = [t for t in self.tasks if t["id"] != task_id]
        self._save()
        return True

    def get_tasks(self) -> list[dict]:
        return self.tasks

    def get_task(self, task_id: str) -> dict | None:
        for t in self.tasks:
            if t["id"] == task_id:
                return t
        return None


_engine = WorkflowEngine()
_scheduler = TaskScheduler()


async def run_workflow(workflow_name: str, target: str = "") -> str:
    wf = _engine.get_workflow(workflow_name)
    if not wf:
        return json.dumps({"error": f"Unknown workflow: {workflow_name}. Available: {[w['name'] for w in _engine.list_workflows()]}"})
    results = []
    for step in wf["steps"]:
        tool = step["tool"]
        params = dict(step["params"])
        if target and "target" not in params:
            params["target"] = target
        results.append({"step": step["name"], "tool": tool, "params": params, "status": "queued"})
    return json.dumps({"workflow": workflow_name, "target": target, "steps": results, "note": "Steps queued. Run each step's tool manually or use run_workflow_step to execute."}, indent=2)


def list_workflows() -> str:
    return json.dumps({"workflows": _engine.list_workflows()}, indent=2)


def create_workflow(name: str, description: str, steps_json: str) -> str:
    result = _engine.create_custom(name, description, steps_json)
    return json.dumps(result, indent=2)


def schedule_task(name: str, workflow: str, schedule: str = "manual", target: str = "") -> str:
    task = _scheduler.add_task(name, workflow, schedule, target)
    return json.dumps(task, indent=2)


def list_scheduled_tasks() -> str:
    return json.dumps({"tasks": _scheduler.get_tasks()}, indent=2)


def remove_scheduled_task(task_id: str) -> str:
    _scheduler.remove_task(task_id)
    return json.dumps({"success": True, "task_id": task_id})
