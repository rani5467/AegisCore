from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from app.core import config
from app.api.auth import get_current_user

router = APIRouter(prefix="/api/config", tags=["config"])

class ConfigUpdate(BaseModel):
    claudeKey: Optional[str] = None
    deepseekKey: Optional[str] = None
    geminiKey: Optional[str] = None
    geminiModel: Optional[str] = None
    virustotalKey: Optional[str] = None
    redisHost: Optional[str] = None
    redisPort: Optional[int] = None
    model: Optional[str] = None

@router.post("/update")
async def update_config(req: ConfigUpdate, user=Depends(get_current_user)):
    """
    Update API keys in memory for the current session.
    """
    if req.claudeKey is not None:
        config.CLAUDE_API_KEY = req.claudeKey
    if req.deepseekKey is not None:
        config.DEEPSEEK_API_KEY = req.deepseekKey
    if req.geminiKey is not None:
        config.GEMINI_API_KEY = req.geminiKey
    if req.geminiModel is not None:
        config.GEMINI_MODEL_NAME = req.geminiModel
    if req.virustotalKey is not None:
        config.VIRUSTOTAL_API_KEY = req.virustotalKey
    if req.redisHost is not None:
        config.REDIS_HOST = req.redisHost
    if req.redisPort is not None:
        config.REDIS_PORT = req.redisPort
    if req.model is not None:
        config.MODEL_NAME = req.model
        
    return {
        "status": "success", 
        "message": "Configuration updated in backend memory",
        "keys_configured": {
            "claude": bool(config.CLAUDE_API_KEY),
            "deepseek": bool(config.DEEPSEEK_API_KEY),
            "gemini": bool(config.GEMINI_API_KEY),
            "virustotal": bool(config.VIRUSTOTAL_API_KEY)
        },
        "gemini_model": config.GEMINI_MODEL_NAME,
        "redis_config": {
            "host": config.REDIS_HOST,
            "port": config.REDIS_PORT
        }
    }
