from typing import Optional, Dict
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel
from app.api.auth import get_current_user
from app.nexus.planner import run_mission
from app.nexus.memory import get_recent_evidence

router = APIRouter(prefix="/api/ai", tags=["ai"])

class ChatRequest(BaseModel):
    message: str
    target: Optional[str] = "127.0.0.1"
    model: str = "nexus" # Ignored, managed by nexus router
    context: Optional[str] = "soc"

# In-memory learning log
LEARNING_LOG = []
ACTIVE_MISSIONS = {}

@router.post("/chat")
async def ai_chat(req: ChatRequest, background_tasks: BackgroundTasks, user=Depends(get_current_user)):
    try:
        # NEXUS Autonomous Mission Entry Point
        LEARNING_LOG.append(f"[NEXUS] User '{user.username}' initiated goal: {req.message[:50]}...")
        
        final_state = await run_mission(goal=req.message, target=req.target)
        
        # Format for backward compatibility
        ai_text = f"Mission completed with status: {final_state.get('status')}. Collected {len(final_state.get('evidence', []))} pieces of evidence."
        
        execution_result = None
        if final_state.get('steps'):
            last_step = final_state['steps'][-1]
            execution_result = {
                "status": "success" if last_step.get('status') == 'done' else "error",
                "output": last_step.get('output', ''),
                "command": last_step.get('command', '')
            }
            LEARNING_LOG.append(f"[EXEC] {last_step.get('command', '')}")

        return {
            "response": ai_text, 
            "execution": execution_result,
            "thought": "Executed via NEXUS Plan-and-Execute Loop",
            "model": "nexus (hybrid E2B/E4B)",
            "status": "success",
            "mission_state": final_state
        }
    except Exception as e:
        return {"error": str(e), "message": "NEXUS Core failed to execute."}

@router.get("/mission/status")
async def mission_status(user=Depends(get_current_user)):
    return {
        "active": len(ACTIVE_MISSIONS) > 0,
        "evidence": get_recent_evidence()
    }

@router.get("/learning-log")
async def get_learning_log(user=Depends(get_current_user)):
    return {"log": LEARNING_LOG[-50:]}
