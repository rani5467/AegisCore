import os
import re
import asyncio
import logging
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from app.api.auth import get_current_user
from app.core import config
from app.core.deps import require_user, require_admin

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/config", tags=["config"], dependencies=[Depends(require_user)])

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
    hexstrikeUnrestricted: Optional[bool] = None
    ollamaCloudKey: Optional[str] = None
    ollamaModel: Optional[str] = None
    grokKey: Optional[str] = None
    grokModel: Optional[str] = None
    mcpEnabled: Optional[bool] = None
    hexstrikePrimaryModel: Optional[str] = None

@router.get("/models")
async def list_models():
    """Fetch available models from OpenRouter."""
    api_key = config.HEXSTRIKE_CLOUD_API_KEY or os.environ.get("HEXSTRIKE_CLOUD_API_KEY") or ""
    if not api_key:
        return {"models": [], "error": "OpenRouter API key not configured"}
    try:
        import httpx
        from app.core.url_policy import assert_pinned_host as _pin
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                _pin("https://openrouter.ai/api/v1/models"),
                headers={"Authorization": f"Bearer {api_key}"},
            )
            data = resp.json()
            models = data.get("data", [])
            # Sort: free models first, then by name
            result = []
            for m in models:
                mid = m.get("id", "")
                # Prepend openrouter/ for LiteLLM compatibility (unless already prefixed)
                litellm_id = f"openrouter/{mid}" if not mid.startswith("openrouter/") else mid
                result.append({
                    "id": litellm_id,
                    "original_id": mid,
                    "name": m.get("name", mid),
                    "free": mid.endswith(":free"),
                    "pricing": m.get("pricing", {}),
                    "context_length": m.get("context_length", 0),
                })
            result.sort(key=lambda x: (0 if x["free"] else 1, x["id"]))
            return {"models": result}
    except Exception as e:
        return {"models": [], "error": str(e)}

@router.post("/update")
async def update_config(req: ConfigUpdate, user=Depends(require_admin)):
    """
    Update API keys in memory for the current session and persist AegisCore config.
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
    if req.grokKey is not None:
        config.XAI_API_KEY = req.grokKey
        os.environ["XAI_API_KEY"] = req.grokKey
        env_updated_flag = True
    if req.grokModel is not None:
        os.environ["GROK_MODEL_NAME"] = req.grokModel
        env_updated_flag = True
    
    if req.hexstrikeMode is not None:
        config.HEXSTRIKE_AI_MODE = req.hexstrikeMode
        env_updated_flag = True

        # Auto-set primary model based on mode
        mode = req.hexstrikeMode
        if mode == 'gemini':
            model_val = req.geminiModel or config.GEMINI_MODEL_NAME
            config.HEXSTRIKE_PRIMARY_MODEL = f"gemini/{model_val}"
        elif mode == 'deepseek':
            config.HEXSTRIKE_PRIMARY_MODEL = "deepseek/deepseek-chat"
        elif mode == 'claude':
            model_val = req.geminiModel or config.HEXSTRIKE_PRIMARY_MODEL
            if not model_val.startswith("anthropic/"):
                config.HEXSTRIKE_PRIMARY_MODEL = f"anthropic/{model_val}"
        elif mode == 'grok':
            model_val = req.grokModel or config.HEXSTRIKE_PRIMARY_MODEL
            if not model_val.startswith("xai/"):
                config.HEXSTRIKE_PRIMARY_MODEL = f"xai/{model_val}"
        elif mode == 'local':
            model_val = req.geminiModel or config.HEXSTRIKE_LOCAL_MODEL
            if not model_val.startswith("ollama/"):
                config.HEXSTRIKE_PRIMARY_MODEL = f"ollama/{model_val}"
        else:
            config.HEXSTRIKE_PRIMARY_MODEL = req.geminiModel or config.HEXSTRIKE_PRIMARY_MODEL
        logger.info("Mode set to '%s' — primary model: %s", mode, config.HEXSTRIKE_PRIMARY_MODEL)
        
        # Local "Sleep" Mode: Unload local models to free up 8GB RAM when switching to cloud
        if req.hexstrikeMode == "cloud":
            try:
                model_name = config.HEXSTRIKE_LOCAL_MODEL
                allowed_prefixes = ("ollama/", "gemini/", "openrouter/", "deepseek/", "anthropic/", "xai/")
                if not model_name or not model_name.startswith(allowed_prefixes):
                    logger.warning("Refusing to stop non-Ollama model: %s", model_name)
                else:
                    proc = await asyncio.create_subprocess_exec("ollama", "stop", model_name)
                    await proc.wait()
            except Exception as e:
                logger.error("Failed to stop local Ollama model: %s", e)
    
    if req.hexstrikeUnrestricted is not None:
        if user.role != "admin":
            raise HTTPException(status_code=403, detail="Only admin users can toggle unrestricted mode")
        config.HEXSTRIKE_UNRESTRICTED_MODE = req.hexstrikeUnrestricted
        logger.warning("Unrestricted mode set to %s by %s", "ENABLED" if req.hexstrikeUnrestricted else "DISABLED", user.username)
        
    if req.mcpEnabled is not None:
        config.MCP_BRIDGE_ENABLED = req.mcpEnabled
        os.environ["MCP_BRIDGE_ENABLED"] = str(req.mcpEnabled).lower()
        env_updated_flag = True
        logger.info("MCP Bridge %s", "ENABLED" if req.mcpEnabled else "DISABLED")
        
    if req.hexstrikeApiKey is not None:
        config.HEXSTRIKE_CLOUD_API_KEY = req.hexstrikeApiKey
        env_updated_flag = True
    
    if req.hexstrikePrimaryModel is not None:
        config.HEXSTRIKE_PRIMARY_MODEL = req.hexstrikePrimaryModel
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

            # Persist primary model — already set by mode handler above
            if req.hexstrikeMode is not None or req.geminiModel is not None or req.hexstrikePrimaryModel is not None:
                env_content = set_env_var(env_content, 'AEGISCORE_PRIMARY_MODEL', config.HEXSTRIKE_PRIMARY_MODEL)

            if req.hexstrikeMode is not None:
                env_content = set_env_var(env_content, 'AEGISCORE_AI_MODE', req.hexstrikeMode)
            if req.hexstrikeApiKey is not None:
                env_content = set_env_var(env_content, 'AEGISCORE_CLOUD_API_KEY', req.hexstrikeApiKey)
                env_content = set_env_var(env_content, 'OPENROUTER_API_KEY', req.hexstrikeApiKey)
            if req.ollamaCloudKey is not None:
                env_content = set_env_var(env_content, 'OLLAMA_CLOUD_API_KEY', req.ollamaCloudKey)
            if req.ollamaModel is not None:
                env_content = set_env_var(env_content, 'AEGISCORE_LOCAL_MODEL', req.ollamaModel)
            if req.grokKey is not None:
                env_content = set_env_var(env_content, 'XAI_API_KEY', req.grokKey)
            if req.grokModel is not None:
                env_content = set_env_var(env_content, 'GROK_MODEL_NAME', req.grokModel)
            if req.mcpEnabled is not None:
                env_content = set_env_var(env_content, 'MCP_BRIDGE_ENABLED', str(req.mcpEnabled).lower())
                
            config.ENV_FILE.write_text(env_content)
        except Exception as e:
            logger.error("Config persistence failure: %s", e)
        
    return {
        "status": "success", 
        "message": "Configuration updated in backend memory",
        "gemini_model": config.GEMINI_MODEL_NAME,
        "mcp_enabled": config.MCP_BRIDGE_ENABLED
    }
