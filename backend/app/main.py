import os
import logging
from pathlib import Path
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

# Internal Imports
from app.api import auth, red_team, blue_team, ai, soc, threat, terminal, dashboard, ws, config_router, nexus_ws, enterprise, attack_graph, soc_enterprise, vuln_intel, bug_bounty_api, ghidra, ctf_workflow_api, decision_api, cloud_security_api, api_security_api, osint_api, file_upload_api, linux_pe_api, windows_pe_api, pivoting_api, payload_extras_api, vuln_aggregator_api, report_gen_api, automation_api, collaboration_api, ad_security_api, container_security_api, wireless_iot_api, orchestrator_api, process_api, strix_api, benchmark_api, upload_api, network_api, integrations_api
from app.api import notes as notes_api
from app.services import mcp_bridge
from app.core import config
from app.core.deployment import validate_single_worker_deployment
from app.core.rate_limiter import add_rate_limiting
from app.core.logging_middleware import RequestLogMiddleware
from app.db.session import engine
from app.db.models import Base

logger = logging.getLogger(__name__)

# Enforce single-worker deployment invariant required by in-memory ApprovalStore/SudoStore/SSHStore
validate_single_worker_deployment()

# P0-5: explicit boot-mode banner — the deployment mode must be visible in
# every boot log, never implied by an absent flag.
from app.core.unrestricted import banner_lines as _mode_banner, effective_mode as _effective_mode, is_unrestricted_active
_raw_mode = getattr(config, "UNRESTRICTED_MODE_STARTUP", False)
_active_mode, _reason = _effective_mode(_raw_mode)
if _raw_mode and not _active_mode:
    logger.warning(
        f"HEXSTRIKE_UNRESTRICTED_MODE was requested in config but deactivated by effective_mode ({_reason}). "
        "Enforcing RESTRICTED execution mode."
    )
    config.HEXSTRIKE_UNRESTRICTED_MODE = False
else:
    config.HEXSTRIKE_UNRESTRICTED_MODE = _active_mode

for _line in _mode_banner(config.HEXSTRIKE_UNRESTRICTED_MODE):
    logger.critical(_line)
if not config.HEXSTRIKE_UNRESTRICTED_MODE:
    logger.info("Execution mode: RESTRICTED (typed tool validation ON)")

# ──────────────────────────────────────────────────────────────────────────────
# Initialization
# ──────────────────────────────────────────────────────────────────────────────

# Alembic owns production schema changes.  Development/test startup keeps the
# lightweight create-all fallback so a fresh local SQLite instance remains
# usable without an operator migration step.
if config.RUNTIME_ENV != "production":
    Base.metadata.create_all(bind=engine)
else:
    logger.info("Production schema management is delegated to Alembic.")

# F-9: missions left 'running' by a previous process are reconciled as
# interrupted at boot — a restart never silently erases mission state.
try:
    from app.services.mission_persistence import reconcile_stale_running
    _stale = reconcile_stale_running()
    if _stale:
        logger.warning("Reconciled %d mission(s) left running by a previous process", _stale)
except Exception:
    logger.error("Stale-mission reconciliation crashed", exc_info=True)

# Bootstrap admin user and default tenant context if none exists
# (skipped for the disposable test database — conftest seeds its own admin)
from app.core import security
from app.db.bootstrap import ensure_default_admin_tenant
from app.db.session import SessionLocal as _SessionLocal
_bootstrap_db = _SessionLocal()
from app.db import models as _m
_admin_username = os.environ.get("DEFAULT_ADMIN_USER", "admin")
_admin_pass = os.environ.get("DEFAULT_ADMIN_PASSWORD", "")
_is_test_db = "aegiscore_test_" in config.DATABASE_URL or "hexstrike_test_" in config.DATABASE_URL

if not _is_test_db:
    _admin = _bootstrap_db.query(_m.User).filter(_m.User.username == _admin_username).first()
    if not _admin and _bootstrap_db.query(_m.User).count() == 0:
        if not _admin_pass:
            import secrets
            _admin_pass = secrets.token_urlsafe(12)
        _admin = _m.User(
            username=_admin_username,
            hashed_password=security.hash_password(_admin_pass),
            role="admin", plan="enterprise", email=os.environ.get("DEFAULT_ADMIN_EMAIL", "admin@cyberai.local"),
        )
        _bootstrap_db.add(_admin)
        _bootstrap_db.commit()
        logger.warning("Default admin created: %s / %s — CHANGE PASSWORD IMMEDIATELY via /api/v1/auth/register", _admin.username, _admin_pass)
    elif _admin and _admin_pass and not security.verify_password(_admin_pass, _admin.hashed_password):
        _admin.hashed_password = security.hash_password(_admin_pass)
        _bootstrap_db.commit()
        logger.info("Default admin password synchronized from environment for %s", _admin.username)
    if _admin and ensure_default_admin_tenant(_bootstrap_db, _admin):
        logger.info("Default Organization & Workspace provisioned for bootstrap admin %s", _admin.username)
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
app.include_router(benchmark_api.router, prefix=API_PREFIX, tags=["Benchmark Engine"])
app.include_router(upload_api.router, prefix=API_PREFIX, tags=["Upload"])

# P0-2: durable mission records
from app.api import mission_api
app.include_router(mission_api.router, prefix=API_PREFIX, tags=["Missions"])
app.include_router(network_api.router, prefix=API_PREFIX, tags=["Network Supervision"])
app.include_router(integrations_api.router, prefix=API_PREFIX, tags=["Enterprise Integrations"])
from app.api import workspaces
app.include_router(workspaces.router, prefix=API_PREFIX, tags=["Workspaces"])

# Sync provider status cache from vault without decrypting plaintext secrets
@app.on_event("startup")
async def initialize_vault_keys():
    from app.db.session import SessionLocal
    from app.core import vault
    db = SessionLocal()
    try:
        vault.sync_configured_providers_cache(db)
    finally:
        db.close()

# Real-time background network discovery lifecycle
@app.on_event("startup")
async def start_network_discovery():
    from app.services.network_daemon import network_daemon
    network_daemon.start_background_loop()

@app.on_event("shutdown")
async def stop_network_discovery():
    from app.services.network_daemon import network_daemon
    network_daemon.stop_background_loop()

# WebSocket routes (not versioned) — specific /ws/nexus before parameterized /ws/{client_id}
app.include_router(nexus_ws.router)
app.include_router(ws.router)

# MCP Integration (Phase 4) — mounted always, gate kept by middleware
mcp_bridge.mount_mcp(app)

@app.middleware("http")
async def mcp_gate_middleware(request: Request, call_next):
    if request.url.path.startswith("/mcp"):
        from fastapi import HTTPException
        from fastapi.responses import JSONResponse
        from app.core.token_validation import decode_token_payload
        from app.core.request_identity import _current_user
        from app.core.tenant_context import (
            ContextLifecycle,
            TenantContext,
            current_tenant_ctx,
            resolve_tenant_context,
        )
        from app.db import models as _models
        from app.db.session import get_db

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

        username = str(payload.get("sub") or "").strip()
        if not username:
            return JSONResponse(status_code=401, content={"detail": "MCP requires authentication"})

        org_selector = request.headers.get("X-Organization-ID")
        ws_selector = request.headers.get("X-Workspace-ID")
        req_id = request.headers.get("X-Request-ID") or request.headers.get("X-Correlation-ID")
        lifecycle = ContextLifecycle(context_type="mcp_request")

        db_override = app.dependency_overrides.get(get_db)
        db_gen = db_override() if db_override is not None else get_db()
        try:
            db = next(db_gen)
        except StopIteration:
            lifecycle.close(reason="mcp_db_unavailable")
            return JSONResponse(status_code=500, content={"detail": "Database session unavailable"})

        try:
            user = db.query(_models.User).filter(_models.User.username == username).first()
            if not user:
                lifecycle.close(reason="mcp_user_not_found")
                return JSONResponse(status_code=401, content={"detail": "MCP requires valid user"})
            if not user.is_active:
                lifecycle.close(reason="mcp_user_inactive")
                return JSONResponse(status_code=403, content={"detail": "Inactive user account"})

            try:
                ctx = resolve_tenant_context(
                    db=db,
                    current_user=user,
                    org_selector=org_selector,
                    ws_selector=ws_selector,
                    request_id=req_id,
                    lifecycle=lifecycle,
                )
            except HTTPException as exc:
                lifecycle.close(reason="mcp_auth_denied")
                return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

            # MCP tool execution requires verified workspace context (no org-only or legacy fallback).
            if not ctx.workspace_id:
                default_ws_id = (
                    user.default_ws_id.strip()
                    if user.default_ws_id and user.default_ws_id.strip()
                    else None
                )
                if not default_ws_id:
                    lifecycle.close(reason="mcp_workspace_required")
                    return JSONResponse(
                        status_code=400,
                        content={"detail": "TENANT_SELECTION_REQUIRED: Workspace context required for MCP"},
                    )
                ws = db.query(_models.Workspace).filter(_models.Workspace.id == default_ws_id).first()
                if not ws or ws.is_archived:
                    lifecycle.close(reason="mcp_workspace_invalid")
                    return JSONResponse(status_code=403, content={"detail": "Default workspace is invalid or inactive"})
                if ws.organization_id != ctx.organization_id:
                    lifecycle.close(reason="mcp_workspace_org_mismatch")
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Workspace default does not belong to selected organization"},
                    )
                ws_mem = (
                    db.query(_models.WorkspaceMembership)
                    .filter(
                        _models.WorkspaceMembership.user_id == user.id,
                        _models.WorkspaceMembership.workspace_id == ws.id,
                    )
                    .first()
                )
                if not ws_mem:
                    lifecycle.close(reason="mcp_workspace_unauthorized")
                    return JSONResponse(status_code=403, content={"detail": "Unauthorized workspace selection"})
                ctx = TenantContext(
                    user_id=ctx.user_id,
                    username=ctx.username,
                    organization_id=ctx.organization_id,
                    workspace_id=ws.id,
                    organization_role=ctx.organization_role,
                    workspace_role=ws_mem.role,
                    request_id=ctx.request_id,
                    scope="workspace",
                    lifecycle=lifecycle,
                )
        finally:
            try:
                db_gen.close()
            except Exception:
                pass

        # P1-F: propagate both authenticated principal and verified TenantContext into MCP tool tasks.
        user_token = _current_user.set(user.username)
        ctx_token = current_tenant_ctx.set(ctx)
        request.state.user_token = token
        request.state.tenant_context = ctx
        try:
            response = await call_next(request)
        except Exception:
            lifecycle.close(reason="mcp_request_error")
            raise
        finally:
            current_tenant_ctx.reset(ctx_token)
            _current_user.reset(user_token)

        orig_iter = getattr(response, "body_iterator", None)
        if orig_iter is not None:
            async def _closing_body_iterator():
                try:
                    async for chunk in orig_iter:
                        yield chunk
                finally:
                    lifecycle.close(reason="mcp_request_completed")

            response.body_iterator = _closing_body_iterator()
        else:
            lifecycle.close(reason="mcp_request_completed")
        return response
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


@app.get("/api/v1/system/capabilities")
async def get_system_capabilities(user=Depends(auth.get_current_user)):
    """Report live host binary, browser sidecar, and LLM provider readiness across domains."""
    import shutil

    ghidra_install = Path(os.environ.get("GHIDRA_INSTALL_DIR", "/usr/share/ghidra"))
    ghidra_headless = (
        shutil.which("analyzeHeadless") is not None
        or (ghidra_install / "support" / "analyzeHeadless").is_file()
    )
    binaries = {
        "nmap": shutil.which("nmap") is not None,
        "sqlmap": shutil.which("sqlmap") is not None,
        "nuclei": shutil.which("nuclei") is not None,
        "nikto": shutil.which("nikto") is not None,
        "gobuster": shutil.which("gobuster") is not None,
        "ffuf": shutil.which("ffuf") is not None,
        "hydra": shutil.which("hydra") is not None,
        "john": shutil.which("john") is not None,
        "hashcat": shutil.which("hashcat") is not None,
        "tshark": shutil.which("tshark") is not None,
        "suricata": shutil.which("suricata") is not None,
        "iptables": shutil.which("iptables") is not None,
        "aircrack_ng": shutil.which("aircrack-ng") is not None,
        "sherlock": shutil.which("sherlock") is not None,
        "theharvester": shutil.which("theHarvester") is not None,
        "docker": shutil.which("docker") is not None,
        "chromium": (
            shutil.which("chromium")
            or shutil.which("chromium-browser")
            or shutil.which("google-chrome")
        ) is not None,
        "binutils": all(shutil.which(b) is not None for b in ("objdump", "readelf", "nm")),
        "ghidra_headless": ghidra_headless,
    }
    sidecar_url = os.environ.get("AEGISCORE_BROWSER_SIDECAR_URL") or getattr(
        config, "AEGISCORE_BROWSER_SIDECAR_URL", ""
    )
    llm_configured = {
        "gemini": bool(getattr(config, "GEMINI_API_KEY", "")),
        "openrouter": bool(
            getattr(config, "OPENROUTER_API_KEY", "")
            or getattr(config, "HEXSTRIKE_CLOUD_API_KEY", "")
        ),
        "anthropic": bool(getattr(config, "ANTHROPIC_API_KEY", "")),
        "openai": bool(os.environ.get("OPENAI_API_KEY", "")),
        "deepseek": bool(getattr(config, "DEEPSEEK_API_KEY", "")),
    }
    domains = {
        "core_nexus": {
            "status": "ready" if any(llm_configured.values()) else "degraded_deterministic_only"
        },
        "recon_and_web": {
            "status": (
                "ready"
                if binaries["nmap"] and (binaries["nuclei"] or binaries["ffuf"])
                else "degraded_missing_binary"
            )
        },
        "reverse_engineering": {
            "status": (
                "ready"
                if binaries["ghidra_headless"]
                else ("degraded_binutils_only" if binaries["binutils"] else "unavailable")
            )
        },
        "browser_probe": {
            "status": "ready" if (sidecar_url or binaries["chromium"]) else "unavailable",
            "sidecar_configured": bool(sidecar_url),
        },
        "blue_team_containment": {
            "status": (
                "ready"
                if binaries["suricata"] and binaries["iptables"]
                else "degraded_missing_binary"
            )
        },
        "wireless_iot": {
            "status": "ready" if binaries["aircrack_ng"] else "degraded_missing_binary"
        },
    }
    return {
        "status": "operational",
        "binaries": binaries,
        "llm_configured": llm_configured,
        "domains": domains,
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

_NO_CACHE_HEADERS = {
    "Cache-Control": "no-cache, no-store, must-revalidate",
    "Pragma": "no-cache",
    "Expires": "0",
}

# Serve the primary SOC dashboard (React SPA)
@app.get("/", include_in_schema=False)
async def serve_root():
    """Serve the modern React SOC dashboard"""
    if REACT_INDEX.is_file():
        return FileResponse(str(REACT_INDEX), headers=_NO_CACHE_HEADERS)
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
        return FileResponse(str(REACT_INDEX), headers=_NO_CACHE_HEADERS)
    
    return HTMLResponse(status_code=404)

