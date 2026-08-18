from fastapi import APIRouter, Depends
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class CTFWorkflowRequest(BaseModel):
    goal: str
    target: str = ""
    category: str = ""


@router.post("/ctf-workflow/run")
async def run_ctf_workflow(req: CTFWorkflowRequest):
    from app.services.ctf_workflow import run_ctf_workflow as ctf_run
    result = await ctf_run(req.goal, req.target, req.category)
    return result


@router.get("/ctf-workflow/categories")
async def list_ctf_categories():
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    return {"categories": mgr.list_categories()}


@router.get("/ctf-workflow/category/{category}")
async def get_ctf_category(category: str):
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    info = mgr.get_workflow(category)
    return info


@router.get("/ctf-workflow/hint/{category}")
async def get_ctf_hint(category: str, step: int = 0):
    from app.services.ctf_workflow import CTFWorkflowManager
    mgr = CTFWorkflowManager()
    result = mgr.get_hint(category, step)
    return {"hint": result}


@router.post("/ctf-workflow/detect")
async def detect_ctf_category(body: dict):
    from app.services.ctf_workflow import detect_ctf_category
    category = detect_ctf_category(body.get("goal", ""), body.get("target", ""))
    return {"category": category}
