from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_role

router = APIRouter(dependencies=[Depends(require_role("admin"))])

class RunWorkflowRequest(BaseModel):
    workflow_name: str
    target: str = ""

class CreateWorkflowRequest(BaseModel):
    name: str
    description: str
    steps_json: str

class ScheduleTaskRequest(BaseModel):
    name: str
    workflow: str
    schedule: str = "manual"
    target: str = ""

class RemoveTaskRequest(BaseModel):
    task_id: str


@router.post("/automation/run")
async def run_workflow(req: RunWorkflowRequest):
    from app.services.automation_engine import run_workflow
    result = await run_workflow(req.workflow_name, req.target)
    return {"result": result}


@router.get("/automation/workflows")
async def list_workflows():
    from app.services.automation_engine import list_workflows
    return {"workflows": list_workflows()}


@router.post("/automation/workflows")
async def create_workflow(req: CreateWorkflowRequest):
    from app.services.automation_engine import create_workflow
    result = create_workflow(req.name, req.description, req.steps_json)
    return {"result": result}


@router.post("/automation/schedule")
async def schedule_task(req: ScheduleTaskRequest):
    from app.services.automation_engine import schedule_task
    result = schedule_task(req.name, req.workflow, req.schedule, req.target)
    return {"result": result}


@router.get("/automation/schedules")
async def list_scheduled_tasks():
    from app.services.automation_engine import list_scheduled_tasks
    return {"tasks": list_scheduled_tasks()}


@router.post("/automation/schedules/remove")
async def remove_scheduled_task(req: RemoveTaskRequest):
    from app.services.automation_engine import remove_scheduled_task
    result = remove_scheduled_task(req.task_id)
    return {"result": result}
