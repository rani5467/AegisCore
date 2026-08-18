from fastapi import APIRouter
from app.api import auth, red_team, blue_team, ai, soc, threat, terminal, dashboard, config_router, enterprise

router = APIRouter(prefix="/api/v1")

router.include_router(auth.router)
router.include_router(red_team.router)
router.include_router(blue_team.router)
router.include_router(ai.router)
router.include_router(soc.router)
router.include_router(threat.router)
router.include_router(terminal.router)
router.include_router(dashboard.router)
router.include_router(config_router.router)
router.include_router(enterprise.router)

@router.get("/health")
async def health_check_v1():
    return {"status": "operational", "version": "1.0", "engine": "NEXUS"}
