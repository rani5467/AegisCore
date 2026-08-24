"""P0-2: mission retrieval API — persisted missions are queryable per user."""

from fastapi import APIRouter, Depends, HTTPException
from app.core.deps import require_user
from app.db import models
from app.services import mission_persistence

router = APIRouter(dependencies=[Depends(require_user)])


@router.get("/missions")
async def list_missions(request_user: models.User = Depends(require_user),
                        limit: int = 50):
    """List the authenticated user's missions (admins use /missions/all)."""
    missions = mission_persistence.list_missions(
        username=request_user.username, limit=limit)
    return {"missions": missions, "count": len(missions)}


@router.get("/missions/all")
async def list_all_missions(request_user: models.User = Depends(require_user),
                            limit: int = 50):
    """Admin-only: list every user's missions."""
    if request_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    missions = mission_persistence.list_missions(
        username=None, limit=limit, include_all=True)
    return {"missions": missions, "count": len(missions)}


@router.get("/missions/{mission_id}")
async def get_mission(mission_id: str,
                      request_user: models.User = Depends(require_user)):
    mission = mission_persistence.get_mission(mission_id)
    if mission is None:
        raise HTTPException(status_code=404, detail="Mission not found")
    if request_user.role != "admin" and mission.get("username") != request_user.username:
        raise HTTPException(status_code=403, detail="Not your mission")
    return mission
