import os
import re
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from app.api.auth import get_current_user
from app.core import config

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
    hexstrikeMode: Optional[str] = None
    hexstrikeApiKey: Optional[str] = None
    ollamaCloudKey: Optional[str] = None
    ollamaModel: Optional[str] = None

@router.post("/update")
async def update_config(req: ConfigUpdate, user=Depends(get_current_user)):
    """
    Update API keys in memory for the current session and persist HexStrike config.
    """
    env_updated_flag = False
    
    if req.claudeKey is not None:
        config.CLAUDE_API_KEY = req.claudeKey
    if req.deepseekKey is not None:
        config.DEEPSEEK_API_KEY = req.deepseekKey
        env_updated_flag = True
    if req.geminiKey is not None:
        config.GEMINI_API_KEY = req.geminiKey
        os.environ["GEMINI_API_KEY"] = req.geminiKey
        env_updated_flag = True
    if req.geminiModel is not None:
        config.GEMINI_MODEL_NAME = req.geminiModel
        os.environ["GEMINI_MODEL_NAME"] = req.geminiModel
        # Also update the fallback model if it's currently a gemini one
        if config.HEXSTRIKE_FALLBACK_MODEL.startswith("gemini/"):
            config.HEXSTRIKE_FALLBACK_MODEL = f"gemini/{req.geminiModel}"
        env_updated_flag = True
    if req.virustotalKey is not None:
        config.VIRUSTOTAL_API_KEY = req.virustotalKey
    if req.redisHost is not None:
        config.REDIS_HOST = req.redisHost
    if req.redisPort is not None:
        config.REDIS_PORT = req.redisPort
    if req.model is not None:
        config.MODEL_NAME = req.model
    if req.ollamaCloudKey is not None:
        config.OLLAMA_CLOUD_API_KEY = req.ollamaCloudKey
        env_updated_flag = True
    if req.ollamaModel is not None:
        config.HEXSTRIKE_LOCAL_MODEL = req.ollamaModel
        env_updated_flag = True
    
    if req.hexstrikeMode is not None:
        config.HEXSTRIKE_AI_MODE = req.hexstrikeMode
        env_updated_flag = True
        
        # Local "Sleep" Mode: Unload local models to free up 8GB RAM when switching to cloud
        if req.hexstrikeMode == "cloud":
            try:
                os.system(f"ollama stop {config.HEXSTRIKE_LOCAL_MODEL} &")
            except Exception as e:
                print(f"[!] Failed to stop local Ollama model: {e}")
        
    if req.hexstrikeApiKey is not None:
        config.HEXSTRIKE_CLOUD_API_KEY = req.hexstrikeApiKey
        env_updated_flag = True
    
    if req.ollamaCloudKey is not None:
        env_updated_flag = True
    
    if req.ollamaModel is not None:
        env_updated_flag = True
        
    if env_updated_flag and hasattr(config, 'ENV_FILE') and config.ENV_FILE.exists():
        import re
        try:
            env_content = config.ENV_FILE.read_text()
            
            # Helper to update or append env var
            def set_env_var(content, key, value):
                if f"{key}=" in content:
                    return re.sub(f'{key}=.*', f'{key}={value}', content)
                else:
                    return content.strip() + f"\n{key}={value}\n"

            if req.geminiKey is not None:
                env_content = set_env_var(env_content, 'GEMINI_API_KEY', req.geminiKey)
            if req.deepseekKey is not None:
                env_content = set_env_var(env_content, 'DEEPSEEK_API_KEY', req.deepseekKey)
            if req.geminiModel is not None:
                env_content = set_env_var(env_content, 'GEMINI_MODEL_NAME', req.geminiModel)
                
                # Determine the primary model string based on the selected mode
                mode = req.hexstrikeMode or config.HEXSTRIKE_AI_MODE
                primary_model = req.geminiModel
                
                if mode == 'gemini':
                    primary_model = f"gemini/{req.geminiModel}"
                elif mode == 'deepseek':
                    primary_model = "deepseek/deepseek-chat"
                elif mode == 'local' and not req.geminiModel.startswith('ollama/'):
                    primary_model = f"ollama/{req.geminiModel}"
                
                env_content = set_env_var(env_content, 'HEXSTRIKE_PRIMARY_MODEL', primary_model)
                config.HEXSTRIKE_PRIMARY_MODEL = primary_model

            if req.hexstrikeMode is not None:
                env_content = set_env_var(env_content, 'HEXSTRIKE_AI_MODE', req.hexstrikeMode)
            if req.hexstrikeApiKey is not None:
                env_content = set_env_var(env_content, 'HEXSTRIKE_CLOUD_API_KEY', req.hexstrikeApiKey)
                env_content = set_env_var(env_content, 'OPENROUTER_API_KEY', req.hexstrikeApiKey)
            if req.ollamaCloudKey is not None:
                env_content = set_env_var(env_content, 'OLLAMA_CLOUD_API_KEY', req.ollamaCloudKey)
            if req.ollamaModel is not None:
                env_content = set_env_var(env_content, 'HEXSTRIKE_LOCAL_MODEL', req.ollamaModel)
                
            config.ENV_FILE.write_text(env_content)
        except Exception as e:
            print(f"[!] Config persistence failure: {e}")
        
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
