import os
import logging
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

# Internal Imports
from app.api import auth, red_team, blue_team, ai, soc, threat, terminal, dashboard, ws, config_router, nexus_ws, enterprise, attack_graph, soc_enterprise, vuln_intel, bug_bounty_api, ghidra, ctf_workflow_api, decision_api, cloud_security_api, api_security_api, osint_api, file_upload_api, linux_pe_api, windows_pe_api, pivoting_api, payload_extras_api, vuln_aggregator_api, report_gen_api, automation_api, collaboration_api, ad_security_api, container_security_api, wireless_iot_api, orchestrator_api, process_api, strix_api
from app.api import notes as notes_api
from app.services import mcp_bridge
from app.core import config
from app.core.rate_limiter import add_rate_limiting
from app.core.logging_middleware import RequestLogMiddleware
from app.db.session import engine
from app.db.models import Base

logger = logging.getLogger(__name__)

# P0-5: explicit boot-mode banner — the deployment mode must be visible in
# every boot log, never implied by an absent flag.
from app.core.unrestricted import banner_lines as _mode_banner
for _line in _mode_banner(getattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", False)):
    logger.critical(_line)
if not getattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", False):
    logger.info("Execution mode: RESTRICTED (typed tool validation ON)")

# ──────────────────────────────────────────────────────────────────────────────
# Initialization
# ──────────────────────────────────────────────────────────────────────────────

# Database migrations via Alembic (run manually: alembic upgrade head)
# Auto-create tables on first run as fallback
Base.metadata.create_all(bind=engine)

# F-9: missions left 'running' by a previous process are reconciled as
# interrupted at boot — a restart never silently erases mission state.
try:
    from app.services.mission_persistence import reconcile_stale_running
    _stale = reconcile_stale_running()
    if _stale:
        logger.warning("Reconciled %d mission(s) left running by a previous process", _stale)
except Exception:
    logger.error("Stale-mission reconciliation crashed", exc_info=True)

# Bootstrap admin user if none exists
# (skipped for the disposable test database — conftest seeds its own admin)
from app.core import security
from app.db.session import SessionLocal as _SessionLocal
_bootstrap_db = _SessionLocal()
from app.db import models as _m
if _bootstrap_db.query(_m.User).count() == 0 and "aegiscore_test_" not in config.DATABASE_URL and "hexstrike_test_" not in config.DATABASE_URL:
    _admin_pass = os.environ.get("DEFAULT_ADMIN_PASSWORD", "")
    if not _admin_pass:
        import secrets
        _admin_pass = secrets.token_urlsafe(12)
    _admin = _m.User(
        username=os.environ.get("DEFAULT_ADMIN_USER", "admin"),
        hashed_password=security.hash_password(_admin_pass),
        role="admin", plan="enterprise", email=os.environ.get("DEFAULT_ADMIN_EMAIL", "admin@cyberai.local"),
    )
    _bootstrap_db.add(_admin)
    _bootstrap_db.commit()
    logger.warning("Default admin created: %s / %s — CHANGE PASSWORD IMMEDIATELY via /api/v1/auth/register", _admin.username, _admin_pass)
_bootstrap_db.close()

# Create App Instance
app = FastAPI(
    title=config.TITLE,
    description=config.DESCRIPTION,
    version=config.VERSION,
    docs_url="/api/docs",
    redoc_url="/api/redoc"
)

# Enterprise CORS Configuration — guard against wildcard with credentials
_cors_origins = config.CORS_ORIGINS
if "*" in _cors_origins and config.CORS_ORIGINS != ["*"]:
    _cors_origins = [o for o in _cors_origins if o != "*"]
    logger.warning("CORS wildcard removed — incompatible with allow_credentials=True")
elif _cors_origins == ["*"]:
    _cors_origins = ["http://localhost:8005"]
    logger.warning("CORS wildcard replaced with localhost default — allow_credentials=True requires explicit origins")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=config.CORS_METHODS,
    allow_headers=config.CORS_HEADERS,
)

# Rate Limiting (protects against abuse on AI chat, terminal, auth)
add_rate_limiting(app)

# Structured JSON logging with request IDs
app.add_middleware(RequestLogMiddleware)

# ──────────────────────────────────────────────────────────────────────────────
# Routing Architecture
# ──────────────────────────────────────────────────────────────────────────────

API_PREFIX = "/api/v1"

# Legacy /api/* aliases (frontend + tests still use the unversioned paths)
from app.api import api_v1
app.include_router(api_v1.router)
app.include_router(auth.router, prefix="/api")
app.include_router(terminal.router, prefix="/api")

@app.get("/api/health")
async def legacy_health():
    return {"status": "operational"}

# Versioned API v1
app.include_router(auth.router, prefix=API_PREFIX)
app.include_router(red_team.router, prefix=API_PREFIX)
app.include_router(blue_team.router, prefix=API_PREFIX)
app.include_router(ai.router, prefix=API_PREFIX)
app.include_router(soc.router, prefix=API_PREFIX)
app.include_router(threat.router, prefix=API_PREFIX)
app.include_router(terminal.router, prefix=API_PREFIX)
app.include_router(config_router.router, prefix=API_PREFIX)
app.include_router(dashboard.router, prefix=API_PREFIX, tags=["Dashboard"])
app.include_router(enterprise.router, prefix=API_PREFIX, tags=["Enterprise"])
app.include_router(attack_graph.router, prefix=API_PREFIX)
app.include_router(soc_enterprise.router, prefix=API_PREFIX)
app.include_router(vuln_intel.router, prefix=API_PREFIX, tags=["Vulnerability Intelligence"])
app.include_router(notes_api.router, prefix=API_PREFIX, tags=["Notes"])
app.include_router(bug_bounty_api.router, prefix=API_PREFIX, tags=["Bug Bounty"])
app.include_router(ghidra.router, prefix=API_PREFIX, tags=["Ghidra"])
app.include_router(ctf_workflow_api.router, prefix=API_PREFIX, tags=["CTF Workflow"])
app.include_router(decision_api.router, prefix=API_PREFIX, tags=["Decision Engine"])
app.include_router(cloud_security_api.router, prefix=API_PREFIX, tags=["Cloud Security"])
app.include_router(api_security_api.router, prefix=API_PREFIX, tags=["API Security"])
app.include_router(osint_api.router, prefix=API_PREFIX, tags=["OSINT Suite"])
app.include_router(file_upload_api.router, prefix=API_PREFIX, tags=["File Upload Testing"])
app.include_router(linux_pe_api.router, prefix=API_PREFIX, tags=["Linux PE"])
app.include_router(windows_pe_api.router, prefix=API_PREFIX, tags=["Windows PE"])
app.include_router(pivoting_api.router, prefix=API_PREFIX, tags=["Pivoting"])
app.include_router(payload_extras_api.router, prefix=API_PREFIX, tags=["Payload Generation"])
app.include_router(vuln_aggregator_api.router, prefix=API_PREFIX, tags=["Vulnerability Aggregator"])
app.include_router(report_gen_api.router, prefix=API_PREFIX, tags=["Report Generator"])
app.include_router(automation_api.router, prefix=API_PREFIX, tags=["Automation"])
app.include_router(collaboration_api.router, prefix=API_PREFIX, tags=["Collaboration"])
app.include_router(ad_security_api.router, prefix=API_PREFIX, tags=["AD Security"])
app.include_router(container_security_api.router, prefix=API_PREFIX, tags=["Container Security"])
app.include_router(wireless_iot_api.router, prefix=API_PREFIX, tags=["Wireless & IoT"])
app.include_router(orchestrator_api.router, prefix=API_PREFIX, tags=["Orchestrator"])
app.include_router(process_api.router, prefix=API_PREFIX, tags=["Process Management"])
# D-9: signal endpoints are a separate admin-gated sub-router
app.include_router(process_api._signal_router, prefix=API_PREFIX, tags=["Process Management"])
app.include_router(strix_api.router, prefix=API_PREFIX, tags=["Strix Tools"])

# P0-2: durable mission records
from app.api import mission_api
app.include_router(mission_api.router, prefix=API_PREFIX, tags=["Missions"])

# WebSocket routes (not versioned)
app.include_router(ws.router)
app.include_router(nexus_ws.router)

# MCP Integration (Phase 4) — mounted always, gate kept by middleware
mcp_bridge.mount_mcp(app)

@app.middleware("http")
async def mcp_gate_middleware(request: Request, call_next):
    if request.url.path.startswith("/mcp"):
        from fastapi.responses import JSONResponse
        from app.core.token_validation import decode_token_payload
        from app.core.request_identity import set_current_user
        if not config.MCP_BRIDGE_ENABLED:
            return JSONResponse(status_code=404, content={"detail": "MCP bridge disabled. Enable from System Config."})
        auth_header = request.headers.get("Authorization", "")
        token = auth_header.removeprefix("Bearer ").strip() if auth_header else ""
        if not token:
            ws_proto = request.headers.get("sec-websocket-protocol", "")
            if ws_proto:
                token = ws_proto.split(",")[0].strip()
        payload = decode_token_payload(token) if token else None
        if payload is None:
            return JSONResponse(status_code=401, content={"detail": "MCP requires authentication"})
        # P1-F: propagate the authenticated identity into the tool-call task
        # so every gated execution is attributable to a real user.
        set_current_user(str(payload.get("sub") or ""))
        request.state.user_token = token
    return await call_next(request)

@app.get("/api/v1/health")
async def health_check():
    """System heartbeat for uptime monitoring"""
    from app.core.unrestricted import status as _unrestricted_status
    return {
        "status": "operational",
        "version": config.VERSION,
        "platform": config.PLATFORM,
        "engine": "NEXUS v4.1",
        # P0-5: the effective deployment mode must be observable, not silent
        "mode": _unrestricted_status(getattr(config, "HEXSTRIKE_UNRESTRICTED_MODE", False)),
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

    # P0-1 containment: reject traversal outright (raw AND percent-encoded
    # forms), then enforce that any served file resolves INSIDE its serving
    # root. Embedded "../" segments previously passed this gate and resolved
    # outside the frontend tree (arbitrary file read).
    from urllib.parse import unquote as _unquote
    _candidate_path = _unquote(full_path)
    if ".." in _candidate_path.split("/"):
        return HTMLResponse(status_code=404)

    # 2. Direct File Access (e.g. /favicon.ico) — contained within each root
    file_path = REACT_DIST / full_path
    try:
        resolved_dist = file_path.resolve()
        resolved_dist.relative_to(REACT_DIST.resolve())
    except (ValueError, OSError):
        resolved_dist = None
    if resolved_dist is not None and resolved_dist.is_file():
        return FileResponse(str(resolved_dist))

    # F-1: legacy PROJECT_ROOT lookup is restricted to an explicit filename
    # allowlist. Serving "any file that resolves inside PROJECT_ROOT" exposed
    # every non-hidden project file by exact path (README.md, docker
    # compose, backend/hash.txt, cyberai.db …) to unauthenticated reads.
    _LEGACY_STATIC_ASSETS = {"app.js", "style.css"}
    if full_path in _LEGACY_STATIC_ASSETS:
        legacy_path = PROJECT_ROOT / full_path
        try:
            resolved_legacy = legacy_path.resolve()
            resolved_legacy.relative_to(PROJECT_ROOT.resolve())
        except (ValueError, OSError):
            resolved_legacy = None
        if resolved_legacy is not None and resolved_legacy.is_file():
            return FileResponse(str(resolved_legacy))
    
    # 3. Client-Side Routing Handover
    if REACT_INDEX.is_file():
        return FileResponse(str(REACT_INDEX))
    
    return HTMLResponse(status_code=404)


