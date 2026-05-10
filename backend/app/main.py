import os
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse

# Internal Imports
from app.api import auth, red_team, blue_team, ai, soc, threat, terminal, dashboard, ws, config_router, nexus_ws, enterprise
from app.services import mcp_bridge
from app.core import config
from app.db.session import engine
from app.db.models import Base

# ──────────────────────────────────────────────────────────────────────────────
# Initialization
# ──────────────────────────────────────────────────────────────────────────────

# Ensure Database is ready
Base.metadata.create_all(bind=engine)

# Create App Instance
app = FastAPI(
    title=config.TITLE,
    description=config.DESCRIPTION,
    version=config.VERSION,
    docs_url="/api/docs",
    redoc_url="/api/redoc"
)

# Enterprise CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ──────────────────────────────────────────────────────────────────────────────
# Routing Architecture
# ──────────────────────────────────────────────────────────────────────────────

# Attach specialized security routers
app.include_router(auth.router)
app.include_router(red_team.router)
app.include_router(blue_team.router)
app.include_router(ai.router)
app.include_router(soc.router)
app.include_router(threat.router)
app.include_router(terminal.router)
app.include_router(dashboard.router)
app.include_router(ws.router)
app.include_router(config_router.router)
app.include_router(nexus_ws.router)
app.include_router(enterprise.router, prefix="/api/enterprise", tags=["Enterprise"])

# MCP Integration (Phase 4)
from app.nexus.tools.mcp_server import mcp_router
app.include_router(mcp_router)
mcp_bridge.mount_mcp(app)

@app.get("/api/health")
async def health_check():
    """System heartbeat for uptime monitoring"""
    return {
        "status": "operational",
        "version": config.VERSION,
        "platform": config.PLATFORM,
        "engine": "NEXUS v4.1"
    }

# ──────────────────────────────────────────────────────────────────────────────
# High-Performance Frontend Serving (Premium React SPA)
# ──────────────────────────────────────────────────────────────────────────────

# Resolve Production Paths
# config.BASE_DIR should be /opt/cyberai/backend (or local project root)
PROJECT_ROOT = config.BASE_DIR.parent
REACT_DIST   = PROJECT_ROOT / "cyberai-frontend" / "dist"
REACT_INDEX  = REACT_DIST / "index.html"
REACT_ASSETS = REACT_DIST / "assets"

# Fallback path if folder structure differs (robust discovery)
if not REACT_INDEX.is_file():
    PROJECT_ROOT = Path("/opt/cyberai")
    REACT_DIST   = PROJECT_ROOT / "cyberai-frontend" / "dist"
    REACT_INDEX  = REACT_DIST / "index.html"
    REACT_ASSETS = REACT_DIST / "assets"

# Mount Static Assets (JS/CSS)
if REACT_ASSETS.is_dir():
    app.mount("/assets", StaticFiles(directory=str(REACT_ASSETS)), name="assets")

# Serve the primary SOC dashboard (React SPA)
@app.get("/", include_in_schema=False)
async def serve_root():
    """Serve the modern React SOC dashboard"""
    if REACT_INDEX.is_file():
        return FileResponse(str(REACT_INDEX))
    return HTMLResponse(
        content="<h1 style='color:red'>Critical Error: Frontend Dist Not Found.</h1><p>Run 'npm run build' in cyberai-frontend/</p>", 
        status_code=404
    )

@app.get("/{full_path:path}", include_in_schema=False)
async def serve_spa(request: Request, full_path: str):
    """
    Intelligent SPA Router:
    1. Prevents hijacking of backend API/WS routes.
    2. Serves actual files if they exist (favicon, etc).
    3. Routes all other traffic to React index for client-side navigation.
    """
    # 1. Protection Gate: Don't intercept API/System routes or Hidden Files
    if full_path.startswith(("api/", "ws/", "docs", "openapi", "assets/", ".")):
        return HTMLResponse(status_code=404)
    
    # 2. Direct File Access (e.g. /favicon.ico)
    # Check REACT_DIST first
    file_path = REACT_DIST / full_path
    if file_path.is_file():
        return FileResponse(str(file_path))
        
    # Check PROJECT_ROOT for legacy assets (app.js, style.css)
    legacy_path = PROJECT_ROOT / full_path
    if legacy_path.is_file():
        return FileResponse(str(legacy_path))
    
    # 3. Client-Side Routing Handover
    if REACT_INDEX.is_file():
        return FileResponse(str(REACT_INDEX))
    
    return HTMLResponse(status_code=404)
