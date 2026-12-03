import os
import re
import asyncio
import logging
from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any
from sqlalchemy.orm import Session

from app.api.auth import get_current_user
from app.core import config, vault
from app.core.deps import require_user, require_admin
from app.core.tenant_context import TenantContext, get_current_tenant_context
from app.core.rbac import Permission, require_org_permission, verify_resource_ownership
from app.db import models, session

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/config", tags=["config"], dependencies=[Depends(require_user)])

class VaultCredentialPayload(BaseModel):
    provider: str
    secret: str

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

def _resolve_safe_vault_org_id(db: Session, user: models.User) -> Optional[str]:
    """
    Resolve active organization ID for vault metadata reads in /config/current.
    Verifies:
        1. Valid active TenantContext if present, OR
        2. user.default_org_id verified against:
           - Existing Organization with status == 'active'
           - Active OrganizationMembership for the user with status == 'active'
           - User role has vault:metadata:read entitlement (owner or admin)
    If any check fails, returns None (fail-closed, returns empty vault metadata).
    """
    # 1. Prefer ambient validated TenantContext if bound and valid
    active_ctx = get_current_tenant_context()
    if active_ctx and active_ctx.is_valid and active_ctx.organization_id:
        from app.core.rbac import check_permission, Permission
        if check_permission(active_ctx, Permission.VAULT_METADATA_READ.value):
            return active_ctx.organization_id
        return None

    # 2. Check default_org_id fallback
    default_org_id = getattr(user, "default_org_id", None)
    if not default_org_id or not str(default_org_id).strip():
        return None

    clean_org_id = str(default_org_id).strip()

    # 3. Verify Organization exists and is active
    org = db.query(models.Organization).filter(
        models.Organization.id == clean_org_id,
        models.Organization.status == "active",
    ).first()
    if not org:
        return None

    # 4. Verify user has an active membership in this Organization
    membership = db.query(models.OrganizationMembership).filter(
        models.OrganizationMembership.user_id == user.id,
        models.OrganizationMembership.organization_id == clean_org_id,
        models.OrganizationMembership.status == "active",
    ).first()
    if not membership:
        return None

    # 5. Verify membership role has vault:metadata:read entitlement (owner or admin)
    from app.core.rbac import ROLE_PERMISSIONS_ORG, Permission
    allowed_perms = ROLE_PERMISSIONS_ORG.get(membership.role, frozenset())
    if Permission.VAULT_METADATA_READ.value not in allowed_perms:
        return None

    return clean_org_id


@router.get("/current")
async def get_current_config(
    user=Depends(require_user),
    db: Session = Depends(session.get_db)
):
    """
    Return current active system configuration with safe masked credential states.
    NEVER returns plaintext secrets to the client.
    """
    user_org_id = _resolve_safe_vault_org_id(db, user)
    if user_org_id:
        vault_status = vault.get_vault_status(db, organization_id=user_org_id)
    else:
        vault_status = {}
    from app.core.unrestricted import effective_mode
    _unrestricted_active, _unrestricted_reason = effective_mode(getattr(config, "UNRESTRICTED_MODE_STARTUP", False))

    return {
        "status": "success",
        "apiUrl": getattr(config, "HEXSTRIKE_API_URL", "http://localhost:8005"),
        "hexstrikeMode": getattr(config, "HEXSTRIKE_AI_MODE", "cloud"),
        "hexstrikePrimaryModel": getattr(config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/nvidia/nemotron-3.5-lightning:free"),
        "geminiModel": getattr(config, "GEMINI_MODEL_NAME", "gemini-3.8-flash"),
        "hexstrikeUnrestricted": _unrestricted_active,
        "unrestrictedModeActive": _unrestricted_active,
        "unrestrictedModeReason": _unrestricted_reason,
        "ollamaModel": getattr(config, "HEXSTRIKE_LOCAL_MODEL", "glm-5.1:cloud"),
        "grokModel": os.environ.get("GROK_MODEL_NAME", "grok-2-1212"),
        "mcpEnabled": getattr(config, "MCP_BRIDGE_ENABLED", False),
        "redisHost": getattr(config, "REDIS_HOST", "localhost"),
        "redisPort": getattr(config, "REDIS_PORT", 6379),

        # Provider Credential Status (Safe Masked Previews & Configured Flags)
        "geminiKey": "",  # Never return plaintext
        "geminiKeyConfigured": vault_status.get("gemini", {}).get("configured", False),
        "geminiKeyMasked": vault_status.get("gemini", {}).get("masked_preview", ""),

        "deepseekKey": "",
        "deepseekKeyConfigured": vault_status.get("deepseek", {}).get("configured", False),
        "deepseekKeyMasked": vault_status.get("deepseek", {}).get("masked_preview", ""),

        "claudeKey": "",
        "claudeKeyConfigured": vault_status.get("claude", {}).get("configured", False),
        "claudeKeyMasked": vault_status.get("claude", {}).get("masked_preview", ""),

        "grokKey": "",
        "grokKeyConfigured": vault_status.get("grok", {}).get("configured", False),
        "grokKeyMasked": vault_status.get("grok", {}).get("masked_preview", ""),

        "hexstrikeApiKey": "",
        "hexstrikeApiKeyConfigured": vault_status.get("openrouter", {}).get("configured", False),
        "hexstrikeApiKeyMasked": vault_status.get("openrouter", {}).get("masked_preview", ""),

        "virustotalKey": "",
        "virustotalKeyConfigured": vault_status.get("virustotal", {}).get("configured", False),
        "virustotalKeyMasked": vault_status.get("virustotal", {}).get("masked_preview", ""),
    }

@router.get("/vault/status")
async def get_vault_status(
    ctx: TenantContext = Depends(require_org_permission(Permission.VAULT_METADATA_READ.value)),
    db: Session = Depends(session.get_db),
):
    """Return status and masked fingerprints for all providers in the credential vault for the active organization."""
    # 1. Primary database isolation: query credentials scoped strictly to active organization
    creds = (
        db.query(models.VaultCredential)
        .filter(models.VaultCredential.organization_id == ctx.organization_id)
        .all()
    )

    # 2. Defense-in-depth resource ownership verification
    for cred in creds:
        verify_resource_ownership(cred, ctx)

    # 3. Format safe provider metadata (zero secret disclosure)
    return {
        "status": "success",
        "providers": vault.get_vault_status(db, organization_id=ctx.organization_id),
    }

@router.post("/vault/credentials")
async def set_vault_credential(
    payload: VaultCredentialPayload,
    ctx: TenantContext = Depends(require_org_permission(Permission.VAULT_SECRET_CREATE.value)),
    db: Session = Depends(session.get_db)
):
    """Store or replace a provider credential encrypted in the vault for the active organization."""
    if not payload.secret or not payload.secret.strip():
        raise HTTPException(status_code=400, detail="Secret value cannot be empty.")
    
    clean_provider = payload.provider.lower().strip()
    if not clean_provider:
        raise HTTPException(status_code=400, detail="Provider name cannot be empty.")

    cred = vault.store_secret(
        db=db,
        provider=clean_provider,
        secret=payload.secret.strip(),
        user=f"user:{ctx.user_id}",
        organization_id=ctx.organization_id,
    )
    return {
        "status": "success",
        "provider": cred.provider,
        "masked_preview": cred.masked_preview,
        "message": f"Credential for '{cred.provider}' stored securely in backend vault."
    }

@router.delete("/vault/credentials/{provider}")
async def delete_vault_credential(
    provider: str,
    ctx: TenantContext = Depends(require_org_permission(Permission.VAULT_SECRET_DELETE.value)),
    db: Session = Depends(session.get_db)
):
    """Revoke and delete a provider credential from the vault for the active organization. Owner only."""
    clean_provider = provider.lower().strip()
    success = vault.delete_secret(
        db=db,
        provider=clean_provider,
        user=f"user:{ctx.user_id}",
        organization_id=ctx.organization_id,
    )
    if not success:
        raise HTTPException(status_code=404, detail=f"No credential found for provider '{provider}'.")
    return {
        "status": "success",
        "provider": clean_provider,
        "message": f"Credential for '{clean_provider}' successfully revoked."
    }

@router.get("/models")
async def list_models():
    """Fetch available models from OpenRouter."""
    api_key = config.HEXSTRIKE_CLOUD_API_KEY or os.environ.get("HEXSTRIKE_CLOUD_API_KEY") or ""
    if not api_key:
        return {"models": [], "error": "OpenRouter API key not configured"}
    try:
        import httpx
        from app.core.url_policy import assert_pinned_host
        url = "https://openrouter.ai/api/v1/models"
        assert_pinned_host(url)
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                url,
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
async def update_config(
    req: ConfigUpdate,
    request: Request,
    user=Depends(require_admin),
    db: Session = Depends(session.get_db)
):
    """
    Update configuration settings.
    Provider credentials are encrypted in the backend Vault and NEVER written to .env.
    Non-sensitive model preferences are persisted to system config.
    """
    env_updated_flag = False
    
    def _is_real_key(val: Optional[str]) -> bool:
        return bool(val and val.strip() and "..." not in val and not val.startswith("****"))

    has_secret_mutation = any(_is_real_key(k) for k in [
        req.claudeKey, req.deepseekKey, req.geminiKey,
        req.grokKey, req.hexstrikeApiKey, req.virustotalKey
    ])

    if has_secret_mutation:
        org_header = request.headers.get("X-Organization-ID")
        from app.core.tenant_context import resolve_tenant_context, ContextLifecycle, current_tenant_ctx
        from app.core.rbac import check_permission, Permission
        lifecycle = ContextLifecycle(context_type="request")
        try:
            ctx = resolve_tenant_context(
                db=db,
                current_user=user,
                org_selector=org_header,
                request_id=request.headers.get("X-Request-ID"),
                lifecycle=lifecycle,
            )
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"TENANT_SELECTION_REQUIRED: Credential updates require valid organization context ({e})",
            )

        token = current_tenant_ctx.set(ctx)
        try:
            if not check_permission(ctx, Permission.VAULT_SECRET_CREATE.value):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="PERMISSION_DENIED: User lacks permission 'vault:secret:create'",
                )

            # Secure Credential Vault Storage (AES-256-GCM) strictly scoped to validated ctx.organization_id
            if _is_real_key(req.claudeKey):
                vault.store_secret(db, "claude", req.claudeKey.strip(), user=f"user:{user.id}", organization_id=ctx.organization_id)
            if _is_real_key(req.deepseekKey):
                vault.store_secret(db, "deepseek", req.deepseekKey.strip(), user=f"user:{user.id}", organization_id=ctx.organization_id)
            if _is_real_key(req.geminiKey):
                vault.store_secret(db, "gemini", req.geminiKey.strip(), user=f"user:{user.id}", organization_id=ctx.organization_id)
            if _is_real_key(req.grokKey):
                vault.store_secret(db, "grok", req.grokKey.strip(), user=f"user:{user.id}", organization_id=ctx.organization_id)
            if _is_real_key(req.hexstrikeApiKey):
                vault.store_secret(db, "openrouter", req.hexstrikeApiKey.strip(), user=f"user:{user.id}", organization_id=ctx.organization_id)
            if _is_real_key(req.virustotalKey):
                vault.store_secret(db, "virustotal", req.virustotalKey.strip(), user=f"user:{user.id}", organization_id=ctx.organization_id)
        finally:
            lifecycle.close(reason="request_completed")
            current_tenant_ctx.reset(token)

    if req.geminiModel is not None:
        config.GEMINI_MODEL_NAME = req.geminiModel
        os.environ["GEMINI_MODEL_NAME"] = req.geminiModel
        if config.HEXSTRIKE_FALLBACK_MODEL.startswith("gemini/"):
            m_val = req.geminiModel
            config.HEXSTRIKE_FALLBACK_MODEL = m_val if m_val.startswith("gemini/") else f"gemini/{m_val}"
        env_updated_flag = True
    if req.redisHost is not None:
        config.REDIS_HOST = req.redisHost
    if req.redisPort is not None:
        config.REDIS_PORT = req.redisPort
    if req.model is not None:
        config.MODEL_NAME = req.model
    if req.ollamaModel is not None:
        config.HEXSTRIKE_LOCAL_MODEL = req.ollamaModel
        env_updated_flag = True
    if req.grokModel is not None:
        os.environ["GROK_MODEL_NAME"] = req.grokModel
        env_updated_flag = True
    
    if req.hexstrikeMode is not None:
        config.HEXSTRIKE_AI_MODE = req.hexstrikeMode
        os.environ["HEXSTRIKE_AI_MODE"] = req.hexstrikeMode
        os.environ["AEGISCORE_AI_MODE"] = req.hexstrikeMode
        env_updated_flag = True

        # Auto-set primary model based on mode if primary model was not explicitly set
        mode = req.hexstrikeMode
        if req.hexstrikePrimaryModel is None:
            if mode == 'gemini':
                model_val = req.geminiModel or config.GEMINI_MODEL_NAME
                config.HEXSTRIKE_PRIMARY_MODEL = model_val if model_val.startswith("gemini/") else f"gemini/{model_val}"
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
            elif mode == 'cloud':
                if not config.HEXSTRIKE_PRIMARY_MODEL.startswith("openrouter/"):
                    config.HEXSTRIKE_PRIMARY_MODEL = "openrouter/nvidia/nemotron-3.5-lightning:free"
        
        config.MODEL_NAME = config.HEXSTRIKE_PRIMARY_MODEL
        os.environ["HEXSTRIKE_PRIMARY_MODEL"] = config.HEXSTRIKE_PRIMARY_MODEL
        os.environ["AEGISCORE_PRIMARY_MODEL"] = config.HEXSTRIKE_PRIMARY_MODEL
        logger.info("Mode set to '%s' — primary model: %s", mode, config.HEXSTRIKE_PRIMARY_MODEL)
        
        # Local "Sleep" Mode: Unload local models to free up 8GB RAM when switching to cloud
        if req.hexstrikeMode == "cloud":
            try:
                import re as _re
                model_name = (config.HEXSTRIKE_LOCAL_MODEL or "").strip()
                if not model_name or not model_name.startswith("ollama/"):
                    logger.warning("Refusing to stop non-Ollama model: %s", model_name)
                else:
                    clean_tag = model_name.removeprefix("ollama/")
                    if not _re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", clean_tag):
                        logger.warning("Refusing to stop invalid Ollama model tag: %s", model_name)
                    else:
                        proc = await asyncio.create_subprocess_exec("ollama", "stop", clean_tag)
                        await proc.wait()
            except Exception as e:
                logger.error("Failed to stop local Ollama model: %s", e)
    
    if req.hexstrikeUnrestricted is not None:
        logger.warning(
            "SECURITY: Rejected attempt by %s to modify read-only execution security boundary 'hexstrikeUnrestricted' via API",
            user.username
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Security setting 'hexstrikeUnrestricted' is read-only. Unrestricted mode can only be enabled via server-side startup configuration and host boot-ID acknowledgment."
        )
        
    if req.mcpEnabled is not None:
        config.MCP_BRIDGE_ENABLED = req.mcpEnabled
        os.environ["MCP_BRIDGE_ENABLED"] = str(req.mcpEnabled).lower()
        env_updated_flag = True
        logger.info("MCP Bridge %s", "ENABLED" if req.mcpEnabled else "DISABLED")
    
    if req.hexstrikePrimaryModel is not None:
        config.HEXSTRIKE_PRIMARY_MODEL = req.hexstrikePrimaryModel
        config.MODEL_NAME = req.hexstrikePrimaryModel
        os.environ["HEXSTRIKE_PRIMARY_MODEL"] = req.hexstrikePrimaryModel
        os.environ["AEGISCORE_PRIMARY_MODEL"] = req.hexstrikePrimaryModel
        env_updated_flag = True
    
    if req.ollamaModel is not None:
        env_updated_flag = True
        
    # Non-sensitive configuration persistence (secrets are exclusively in vault)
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

            if req.geminiModel is not None:
                env_content = set_env_var(env_content, 'GEMINI_MODEL_NAME', req.geminiModel)

            # Persist primary model
            if req.hexstrikeMode is not None or req.geminiModel is not None or req.hexstrikePrimaryModel is not None:
                env_content = set_env_var(env_content, 'AEGISCORE_PRIMARY_MODEL', config.HEXSTRIKE_PRIMARY_MODEL)
                env_content = set_env_var(env_content, 'HEXSTRIKE_PRIMARY_MODEL', config.HEXSTRIKE_PRIMARY_MODEL)

            if req.hexstrikeMode is not None:
                env_content = set_env_var(env_content, 'AEGISCORE_AI_MODE', req.hexstrikeMode)
                env_content = set_env_var(env_content, 'HEXSTRIKE_AI_MODE', req.hexstrikeMode)


            if req.ollamaModel is not None:
                env_content = set_env_var(env_content, 'AEGISCORE_LOCAL_MODEL', req.ollamaModel)
                env_content = set_env_var(env_content, 'HEXSTRIKE_LOCAL_MODEL', req.ollamaModel)
            if req.grokModel is not None:
                env_content = set_env_var(env_content, 'GROK_MODEL_NAME', req.grokModel)
            if req.mcpEnabled is not None:
                env_content = set_env_var(env_content, 'MCP_BRIDGE_ENABLED', str(req.mcpEnabled).lower())
                
            config.ENV_FILE.write_text(env_content)
        except Exception as e:
            logger.error("Config persistence failure: %s", e)
        
    try:
        from app.nexus.router import reset_model_blacklist
        reset_model_blacklist()
        logger.info("Model cooldowns reset following UI configuration update")
    except Exception:
        pass

    return {
        "status": "success", 
        "message": "Configuration updated in backend memory and secure vault",
        "primary_model": config.HEXSTRIKE_PRIMARY_MODEL,
        "ai_mode": config.HEXSTRIKE_AI_MODE,
        "gemini_model": config.GEMINI_MODEL_NAME,
        "mcp_enabled": config.MCP_BRIDGE_ENABLED
    }
