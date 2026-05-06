import asyncio
import uuid
from typing import Dict, Any, Optional, List
from datetime import datetime

class TaskManager:
    def __init__(self):
        self.tasks: Dict[str, Dict[str, Any]] = {}

    async def create_task(self, name: str, command: str, coro) -> str:
        task_id = str(uuid.uuid4())[:8]
        self.tasks[task_id] = {
            "id": task_id,
            "name": name,
            "command": command,
            "status": "running",
            "started_at": datetime.now().isoformat(),
            "completed_at": None,
            "output": "",
            "error": None
        }
        
        # Run in background
        asyncio.create_task(self._run_and_track(task_id, coro))
        return task_id

    async def _run_and_track(self, task_id: str, coro):
        try:
            output = await coro
            self.tasks[task_id]["status"] = "completed"
            self.tasks[task_id]["output"] = output
        except Exception as e:
            self.tasks[task_id]["status"] = "failed"
            self.tasks[task_id]["error"] = str(e)
        finally:
            self.tasks[task_id]["completed_at"] = datetime.now().isoformat()

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        return self.tasks.get(task_id)

    def list_tasks(self) -> List[Dict[str, Any]]:
        return list(self.tasks.values())

# Global instance
manager = TaskManager()
