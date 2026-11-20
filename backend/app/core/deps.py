from fastapi import Depends, HTTPException
from app.api.auth import get_current_user
from app.db import models
from app.core.tenant_context import (
    TenantContext,
    get_current_tenant_context,
    get_tenant_context,
    get_validated_tenant_context,
    require_organization,
    require_workspace,
    resolve_tenant_context,
)

__all__ = [
    "TenantContext",
    "get_current_tenant_context",
    "get_validated_tenant_context",
    "get_tenant_context",
    "require_organization",
    "require_workspace",
    "resolve_tenant_context",
    "require_user",
    "require_role",
    "require_admin",
]

def require_user(current_user: models.User = Depends(get_current_user)) -> models.User:
    """Require any authenticated user."""
    return current_user

def require_role(*roles: str):
    """Dependency factory — require one of the given roles.

    Usage:
        router = APIRouter(dependencies=[Depends(require_role("admin"))])
        # or per-route:
        @router.post("/x")
        async def x(user: models.User = Depends(require_role("admin"))):
    """
    def checker(current_user: models.User = Depends(require_user)) -> models.User:
        if current_user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient role")
        return current_user
    return checker

def require_admin(current_user: models.User = Depends(require_role("admin"))) -> models.User:
    """Require the admin role."""
    return current_user