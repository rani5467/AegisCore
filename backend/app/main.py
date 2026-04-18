import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse
from app.api import auth, red_team, blue_team, ai, soc, threat, terminal, dashboard, ws, config_router, nexus_ws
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

# Mount MCP Bridge
mcp_bridge.mount_mcp(app)

@app.get("/api/health")
async def health_check():
    return {"status": "ok", "backend": "connected"}

FRONTEND_DIR = None
for d in config.FRONTEND_DIRS:
    if d.is_dir() and (d / "index.html").exists():
        FRONTEND_DIR = d
        break

if FRONTEND_DIR:
    if (FRONTEND_DIR / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIR / "assets")), name="assets")
    
    @app.get("/{full_path:path}")
    async def serve_frontend(request: Request, full_path: str):
        if full_path.startswith("api/") or full_path.startswith("ws/") or full_path.startswith("docs") or full_path.startswith("openapi"):
            return HTMLResponse(status_code=404)
        file_path = FRONTEND_DIR / full_path
        if file_path.is_file():
            return FileResponse(str(file_path))
        return FileResponse(str(FRONTEND_DIR / "index.html"))
