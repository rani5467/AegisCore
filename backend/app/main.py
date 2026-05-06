import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse
from app.api import auth, red_team, blue_team, ai, soc, threat, terminal, dashboard, ws, config_router, nexus_ws, enterprise
from app.services import mcp_bridge
from app.core import config
from app.db.session import engine
from app.db.models import Base

# Initialize database
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=config.TITLE,
    description=config.DESCRIPTION,
    version=config.VERSION
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include Routers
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

from app.nexus.tools.mcp_server import mcp_router
app.include_router(mcp_router)

# Mount MCP Bridge
mcp_bridge.mount_mcp(app)

@app.get("/api/health")
async def health_check():
    return {"status": "operational", "version": config.VERSION, "platform": config.PLATFORM}

# ── Serve the React Frontend (cyberai-frontend/dist/) ────────────────────────
PROJECT_ROOT   = config.BASE_DIR.parent          # /home/kam/Desktop/files (6)/
REACT_DIST     = PROJECT_ROOT / "cyberai-frontend" / "dist"
REACT_INDEX    = REACT_DIST / "index.html"
REACT_ASSETS   = REACT_DIST / "assets"

# Mount compiled JS/CSS assets
if REACT_ASSETS.is_dir():
    app.mount("/assets", StaticFiles(directory=str(REACT_ASSETS)), name="assets")

@app.get("/", include_in_schema=False)
async def serve_root():
    if REACT_INDEX.is_file():
        return FileResponse(str(REACT_INDEX), media_type="text/html")
    return HTMLResponse("<h1>Frontend not built. Run: cd cyberai-frontend && npm run build</h1>", status_code=503)

@app.get("/{full_path:path}", include_in_schema=False)
async def serve_spa(request: Request, full_path: str):
    # Don't intercept backend routes
    if full_path.startswith(("api/", "ws/", "docs", "openapi", "assets/")):
        return HTMLResponse(status_code=404)
    # Serve exact file if it exists in dist (e.g. favicon, vite.svg)
    file_path = REACT_DIST / full_path
    if file_path.is_file():
        return FileResponse(str(file_path))
    # All other routes → React SPA index.html (client-side routing)
    if REACT_INDEX.is_file():
        return FileResponse(str(REACT_INDEX), media_type="text/html")
    return HTMLResponse(status_code=404)
