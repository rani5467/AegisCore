import copy
import hashlib
import ipaddress
import re
import os
import asyncio
import time
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status as http_status
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.db import models, session
from app.api.auth import get_current_user
from app.core.deps import require_admin, require_user
from app.core.tenant_context import (
    TenantContext,
    current_tenant_ctx,
    get_current_tenant_context,
    require_workspace,
)
from app.services import ai_service
from app.api.ws import broadcast
from app.core import exec_gate as _gate_module
from app.core.exec_gate import ExecRequest, GateDenied
from app.core.rbac import Permission, check_permission

# --- Autonomous Quarantine State (partitioned strictly by (organization_id, workspace_id)) ---
# Tracks: (org_id, ws_id) -> {IP -> {"count": int, "first_seen": float}}
SCAN_MONITOR: Dict[tuple[str, str], Dict[str, Dict]] = {}
BLOCK_HISTORY: Dict[tuple[str, str], set] = {}

router = APIRouter(prefix="/blue", tags=["blue_team"])


def _resolve_blue_tenant_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    ctx.validate()
    if not ctx.organization_id or not str(ctx.organization_id).strip():
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="TENANT_ORGANIZATION_REQUIRED: Active organization context required",
        )
    if not ctx.workspace_id or not str(ctx.workspace_id).strip():
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="TENANT_WORKSPACE_REQUIRED: Active workspace context required",
        )
    org_id = str(ctx.organization_id).strip()
    ws_id = str(ctx.workspace_id).strip()
    if organization_id is not None and str(organization_id).strip() != org_id:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit organization_id does not match active TenantContext",
        )
    if workspace_id is not None and str(workspace_id).strip() != ws_id:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit workspace_id does not match active TenantContext",
        )
    return org_id, ws_id

class LogAnalysisRequest(BaseModel):
    log: str

class FirewallRequest(BaseModel):
    ip: str

class NetScanRequest(BaseModel):
    target: str

ALERT_RULES = [
    {"pattern": r"Failed password", "type": "brute_force", "severity": "high", "auto_action": "flag"},
    {"pattern": r"UNION(?:\s+|%20|\+)SELECT|OR(?:\s+|%20|\+)1=1|DROP(?:\s+|%20|\+)TABLE", "type": "sqli", "severity": "critical", "auto_action": "block"},
    {"pattern": r"<script>|javascript:|onerror=", "type": "xss", "severity": "high", "auto_action": "flag"},
    {"pattern": r"\.\.\/\.\.\/|etc\/passwd|etc\/shadow", "type": "path_traversal", "severity": "critical", "auto_action": "block"},
    {"pattern": r"cmd\.exe|powershell|/bin/sh|/bin/bash", "type": "command_injection", "severity": "critical", "auto_action": "block"},
]

async def _gated(argv: List[str], user: str = "system", reason: str = "blue-team action"):
    """Route a blue-team command through the authoritative exec gate."""
    req = ExecRequest(argv=list(argv), source="blue-team", user=user,
                      target="", reason=reason, timeout=60)
    return await _gate_module.exec_gate(req)

@router.post("/analyze-log")
async def analyze_log(
    request: LogAnalysisRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    _, ws_id = _resolve_blue_tenant_scope(ctx)
    log_text = request.log
    matches = [rule for rule in ALERT_RULES if re.search(rule["pattern"], log_text, re.IGNORECASE)]
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', log_text)

    result = {
        "log": log_text, "matches": matches, "ips": ips,
        "severity": max([m["severity"] for m in matches], default="info", key=lambda x: {"critical":4,"high":3,"medium":2,"low":1,"info":0}.get(x,0)),
        "auto_actions": list(set([m["auto_action"] for m in matches])),
        "timestamp": datetime.now().isoformat()
    }

    if matches:
        alert_id = hashlib.md5(f"{ws_id}_{log_text}{datetime.now().time()}".encode()).hexdigest()[:8]
        alert = models.Alert(
            id=alert_id,
            workspace_id=ws_id,
            severity=result["severity"],
            type=matches[0]["type"],
            source_ip=ips[0] if ips else "unknown",
            description=f"Détection: {matches[0]['type']} — {log_text[:100]}",
            status="new",
            auto_action=result["auto_actions"],
        )
        db.add(alert)
        db.commit()

    return result

@router.post("/suricata-rule")
async def generate_suricata_rule(
    request: dict,
    user=Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    _resolve_blue_tenant_scope(ctx)
    attack_type = request.get("type", "generic")
    target = request.get("target", "any")
    rules = {
        "sqli": f'alert http any any -> {target} any (msg:"SQL Injection Detected"; content:"UNION SELECT"; nocase; http_uri; sid:9000001;)',
        "xss": f'alert http any any -> {target} any (msg:"XSS Attack Detected"; content:"<script>"; nocase; http_uri; sid:9000002;)',
        "scan": f'alert tcp any any -> {target} any (msg:"Port Scan Detected"; flags:S; threshold:type both,track by_src,count 20,seconds 5; sid:9000003;)',
    }
    rule = rules.get(attack_type, f'alert tcp any any -> {target} any (msg:"Security Alert - {attack_type}"; sid:9999999;)')
    return {"rule": rule, "type": attack_type, "install_cmd": f'echo \'{rule}\' >> /etc/suricata/rules/cyberai.rules && suricata-update && systemctl restart suricata'}

def _get_tenant_firewall_entries(
    db: Session,
    org_id: str,
    ws_id: str,
) -> List[Dict[str, Optional[str]]]:
    """Return active firewall/block entries strictly scoped to (org_id, ws_id)."""
    entries_by_key: Dict[tuple[str, str], Dict[str, Optional[str]]] = {}

    alerts = (
        db.query(models.Alert)
        .join(models.Workspace, models.Workspace.id == models.Alert.workspace_id)
        .filter(
            models.Alert.workspace_id == ws_id,
            models.Workspace.organization_id == org_id,
            models.Alert.type.in_(("firewall_block", "emergency_lockdown")),
            models.Alert.status == "blocked",
        )
        .order_by(models.Alert.timestamp.desc())
        .all()
    )
    for alert in alerts:
        ip = str(alert.source_ip or "").strip()
        if not ip:
            continue
        target = "LOCKDOWN" if alert.type == "emergency_lockdown" else "DROP"
        key = (target, ip)
        if key not in entries_by_key:
            entries_by_key[key] = {
                "target": target,
                "ip": ip,
                "source": "alert",
                "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
            }

    for ip in sorted(BLOCK_HISTORY.get((org_id, ws_id), set())):
        clean_ip = str(ip or "").strip()
        if not clean_ip:
            continue
        key = ("DROP", clean_ip)
        if key not in entries_by_key:
            entries_by_key[key] = {
                "target": "DROP",
                "ip": clean_ip,
                "source": "block_history",
                "timestamp": None,
            }

    blocks: List[Dict[str, Optional[str]]] = []
    for idx, entry in enumerate(entries_by_key.values(), start=1):
        blocks.append({
            "num": str(idx),
            "target": entry["target"],
            "ip": entry["ip"],
            "source": entry["source"],
            "timestamp": entry["timestamp"],
        })
    return blocks


@router.get("/firewall")
async def get_firewall_rules(
    user=Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Return tenant-scoped firewall state without reading host-wide iptables."""
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    if not check_permission(ctx, Permission.INCIDENT_READ.value):
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="FORBIDDEN: Missing incident read permission for firewall status",
        )
    entries = _get_tenant_firewall_entries(db, org_id, ws_id)
    if not entries:
        return {"rules": f"No tenant-scoped firewall rules recorded for workspace {ws_id}."}
    lines = [f"Chain TENANT-INPUT (org={org_id}, workspace={ws_id})"]
    for entry in entries:
        ts_suffix = f" ({entry['timestamp']})" if entry.get("timestamp") else ""
        lines.append(
            f"{entry['num']}. {entry['target']} all -- {entry['ip']} -> 0.0.0.0/0 [source={entry['source']}]{ts_suffix}"
        )
    return {"rules": "\n".join(lines)}


def _resolve_read_only_root(env_name: str, default_path: str | Path) -> Path:
    raw = os.environ.get(env_name, "").strip()
    return Path(os.path.abspath(raw) if raw else os.path.abspath(str(default_path))).resolve()


def _resolve_blue_authorized_networks(
    db: Session,
    org_id: str,
    ws_id: str,
    requested_targets: Optional[List[str]] = None,
    *,
    require_whitelist: bool = True,
):
    from app.services.network_daemon import (
        parse_authorized_networks,
        _validate_requested_networks,
    )

    ws = (
        db.query(models.Workspace)
        .filter(
            models.Workspace.id == ws_id,
            models.Workspace.organization_id == org_id,
        )
        .first()
    )
    if ws is None:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Workspace not found in active organization",
        )
    try:
        allowed_nets = parse_authorized_networks(ws.target_whitelist or [])
        if require_whitelist or requested_targets is not None:
            _validate_requested_networks(requested_targets, allowed_nets)
    except ValueError as e:
        raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=str(e))
    except PermissionError as e:
        raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=str(e))
    return allowed_nets


def _validate_forensic_tenant_path(resolved: Path, org_id: str, ws_id: str) -> None:
    """Deny access to other tenants' upload/report/evidence partitions without creating directories."""
    from app.api.upload_api import UPLOADS_DIR
    from app.services.ctf_logger import _DEFAULT_EVIDENCE_ROOT
    from app.services.ghidra_headless_service import _tenant_partition_path
    from app.services.report_generator import REPORTS_DIR

    uploads_root = _resolve_read_only_root("AEGISCORE_UPLOADS_DIR", UPLOADS_DIR)
    reports_root = _resolve_read_only_root("AEGISCORE_REPORTS_DIR", REPORTS_DIR)
    evidence_root = _resolve_read_only_root("AEGISCORE_EVIDENCE_LOG_DIR", _DEFAULT_EVIDENCE_ROOT)

    roots_and_allowed = [
        (uploads_root, _tenant_partition_path(uploads_root, org_id, ws_id)),
        (reports_root, _tenant_partition_path(reports_root, org_id, ws_id)),
        (evidence_root, _tenant_partition_path(evidence_root, org_id, ws_id)),
    ]
    for root, own_dir in roots_and_allowed:
        if resolved.is_relative_to(root):
            if not resolved.is_relative_to(own_dir):
                raise HTTPException(
                    status_code=http_status.HTTP_403_FORBIDDEN,
                    detail="CROSS_TENANT_DENIED: Path belongs to another tenant or quarantined legacy storage",
                )


@router.post("/firewall/block")
async def block_ip(
    req: FirewallRequest,
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Optional[Session] = Depends(session.get_db),
):
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    try:
        result = await _gated(["iptables", "-A", "INPUT", "-s", req.ip, "-j", "DROP"],
                              user=user.username if user else "system")
    except GateDenied as e:
        return {"status": "security_violation", "output": f"Gate denial: {e}"}
    out = result.get("stdout") or result.get("stderr") or ""
    BLOCK_HISTORY.setdefault((org_id, ws_id), set()).add(req.ip)

    if db is not None:
        try:
            alert_id = hashlib.md5(f"block_{ws_id}_{req.ip}_{time.time()}".encode()).hexdigest()[:8]
            alert = models.Alert(
                id=alert_id,
                workspace_id=ws_id,
                severity="high",
                type="firewall_block",
                source_ip=req.ip,
                description=f"Host quarantined: {req.ip} dropped via iptables",
                status="blocked",
                assignee=user.username if user else "system"
            )
            db.add(alert)
            db.commit()
            await broadcast(
                {"type": "alert", "data": {
                    "id": alert_id, "workspace_id": ws_id, "severity": "high", "type": "firewall_block",
                    "source_ip": req.ip, "description": alert.description,
                    "status": "blocked", "timestamp": datetime.now().isoformat()
                }},
                organization_id=org_id,
                workspace_id=ws_id,
            )
        except Exception:
            pass
    return {"status": "success", "message": out or f"{req.ip} blocked in iptables"}

@router.post("/forensic/metadata")
async def analyze_metadata(
    filepath: str,
    mission_id: Optional[str] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user=Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    """Extract metadata using exiftool and index as tenant-scoped forensic evidence."""
    from app.core.paths import check_operation, SafePathError

    org_id, ws_id = _resolve_blue_tenant_scope(ctx, organization_id, workspace_id)
    resolved = Path(filepath).resolve()
    try:
        check_operation(str(resolved), "read")
    except SafePathError as e:
        return {"status": "error", "output": f"Path not allowed: {e}"}
    _validate_forensic_tenant_path(resolved, org_id, ws_id)

    try:
        result = await _gated(["exiftool", str(resolved)],
                              user=user.username if user else "system")
    except GateDenied as e:
        return {"status": "error", "output": f"Gate denial: {e}"}
    out = result.get("stdout") or result.get("output") or result.get("stderr") or ""
    if result.get("returncode") == 0:
        from app.nexus import memory
        effective_mission_id = (
            mission_id.strip() if mission_id and mission_id.strip() else f"ws_{ws_id}"
        )
        try:
            memory.store_evidence(
                step_id=int(time.time()),
                findings=[f"Forensic Metadata for {filepath}:\n{out}"],
                mission_id=effective_mission_id,
                organization_id=org_id,
                workspace_id=ws_id,
            )
        except ValueError as ve:
            msg = str(ve)
            if "CROSS_TENANT_DENIED" in msg or "MISMATCH" in msg or "EXPIRED" in msg:
                raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=msg)
            raise HTTPException(status_code=http_status.HTTP_400_BAD_REQUEST, detail=msg)
        except Exception:
            pass
    return {"status": "success", "output": out}

_DEFAULT_DECOY_CONFIG = {
    "ssh": {"id": "ssh", "name": "SSH Decoy (Port 22)", "active": True, "port": 22},
    "web": {"id": "web", "name": "Web Portal Honey (Port 80)", "active": False, "port": 80},
    "smb": {"id": "smb", "name": "SMB Ghost Share (Port 445)", "active": False, "port": 445},
}
DECOY_CONFIG: Dict[tuple[str, str], Dict[str, Dict]] = {}


def _get_tenant_decoys(org_id: str, ws_id: str) -> Dict[str, Dict]:
    key = (org_id, ws_id)
    if key not in DECOY_CONFIG:
        DECOY_CONFIG[key] = copy.deepcopy(_DEFAULT_DECOY_CONFIG)
    return DECOY_CONFIG[key]


@router.get("/decoys")
async def get_decoys(
    user=Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    return {"decoys": list(_get_tenant_decoys(org_id, ws_id).values())}

@router.post("/decoys/toggle")
async def toggle_decoy(
    req: dict,
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Optional[Session] = Depends(session.get_db),
):
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    tenant_decoys = _get_tenant_decoys(org_id, ws_id)
    decoy_id = req.get("decoy_id")
    if decoy_id not in tenant_decoys:
        return {"status": "error", "message": "Unknown decoy"}
    tenant_decoys[decoy_id]["active"] = not tenant_decoys[decoy_id]["active"]
    active = tenant_decoys[decoy_id]["active"]
    if active and db is not None:
        try:
            alert_id = hashlib.md5(f"decoy_{ws_id}_{decoy_id}_{time.time()}".encode()).hexdigest()[:8]
            alert = models.Alert(
                id=alert_id,
                workspace_id=ws_id,
                severity="info",
                type="decoy_activated",
                source_ip="127.0.0.1",
                description=f"Decoy sensor activated: {tenant_decoys[decoy_id]['name']}",
                status="investigating",
                assignee=user.username if user else "system"
            )
            db.add(alert)
            db.commit()
        except Exception:
            pass
    await broadcast(
        "decoy_update",
        {"decoy": decoy_id, "active": active, "workspace_id": ws_id},
        organization_id=org_id,
        workspace_id=ws_id,
    )
    return {"status": "success", "decoy": decoy_id, "active": active}

def _read_tenant_evidence_tail(org_id: str, ws_id: str, limit: int = 40) -> List[str]:
    """Read tail lines strictly from the active tenant's isolated evidence log (read-only)."""
    from app.core.secret_redaction import redact_all_credentials, redact_retrieved_credentials
    from app.services.ctf_logger import _DEFAULT_EVIDENCE_ROOT
    from app.services.ghidra_headless_service import _tenant_partition_path

    evidence_root = _resolve_read_only_root("AEGISCORE_EVIDENCE_LOG_DIR", _DEFAULT_EVIDENCE_ROOT)
    own_dir = _tenant_partition_path(evidence_root, org_id, ws_id)
    log_path = (own_dir / "evidence_log.md").resolve()
    if not log_path.is_relative_to(own_dir) or not log_path.is_file():
        return []
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    entries = [ln.strip() for ln in lines[4:] if ln.strip()][-limit:]
    return [redact_retrieved_credentials(redact_all_credentials(ln)) for ln in entries]


@router.get("/logs")
async def incident_logs(
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Return security audit logs, alerts, and evidence strictly scoped to the active tenant."""
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    records: List[str] = []

    audit_rows = (
        db.query(models.AuditLog)
        .filter(
            models.AuditLog.organization_id == org_id,
            models.AuditLog.workspace_id == ws_id,
        )
        .order_by(models.AuditLog.timestamp.desc(), models.AuditLog.id.desc())
        .limit(50)
        .all()
    )
    for row in reversed(audit_rows):
        ts = row.timestamp.isoformat() if row.timestamp else "unknown"
        target_part = f" target={row.target}" if row.target else ""
        records.append(
            f"[AUDIT {ts}] user={row.username} action={row.action}{target_part} status={row.status}"
        )

    alert_rows = (
        db.query(models.Alert)
        .join(models.Workspace, models.Workspace.id == models.Alert.workspace_id)
        .filter(
            models.Alert.workspace_id == ws_id,
            models.Workspace.organization_id == org_id,
        )
        .order_by(models.Alert.timestamp.desc())
        .limit(50)
        .all()
    )
    for alert in reversed(alert_rows):
        ts = alert.timestamp.isoformat() if alert.timestamp else "unknown"
        records.append(
            f"[ALERT {ts}] [{alert.severity}] type={alert.type} src={alert.source_ip} status={alert.status} - {alert.description}"
        )

    for ev_line in _read_tenant_evidence_tail(org_id, ws_id):
        records.append(f"[EVIDENCE] {ev_line}")

    if not records:
        return {"logs": f"No tenant-scoped security logs recorded for workspace {ws_id}."}
    return {"logs": "\n".join(records)}

@router.post("/network-scan")
async def network_ping_sweep(
    req: NetScanRequest,
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    _resolve_blue_authorized_networks(
        db,
        org_id,
        ws_id,
        requested_targets=[req.target],
        require_whitelist=True,
    )
    return await _gated(["nmap", "-sn", req.target],
                        user=user.username if user else "system")

@router.post("/emergency-lockdown")
async def emergency_lockdown(
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Optional[Session] = Depends(session.get_db),
):
    """Drop ALL incoming traffic except localhost — real iptables lockdown."""
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    cmds = [
        ["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-j", "DROP"],
    ]
    results = []
    for argv in cmds:
        result = await _gated(argv, user=user.username if user else "system")
        results.append(result.get("stdout") or result.get("stderr") or "OK")

    if db is not None:
        try:
            alert_id = hashlib.md5(f"lockdown_{ws_id}_{time.time()}".encode()).hexdigest()[:8]
            alert = models.Alert(
                id=alert_id,
                workspace_id=ws_id,
                severity="critical",
                type="emergency_lockdown",
                source_ip="0.0.0.0/0",
                description="EMERGENCY LOCKDOWN: Dropped all non-established inbound traffic",
                status="blocked",
                assignee=user.username if user else "system"
            )
            db.add(alert)
            db.commit()
            await broadcast(
                {"type": "alert", "data": {
                    "id": alert_id, "workspace_id": ws_id, "severity": "critical", "type": "emergency_lockdown",
                    "source_ip": "0.0.0.0/0", "description": alert.description,
                    "status": "blocked", "timestamp": datetime.now().isoformat()
                }},
                organization_id=org_id,
                workspace_id=ws_id,
            )
        except Exception:
            pass
    return {"status": "lockdown_active", "message": "All incoming traffic dropped. Only localhost and established connections allowed.", "details": results}

@router.get("/blacklist")
async def get_blacklist(
    user=Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Return tenant-scoped blocked IP entries without querying host-wide iptables."""
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    if not check_permission(ctx, Permission.INCIDENT_READ.value):
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="FORBIDDEN: Missing incident read permission for blacklist status",
        )
    entries = _get_tenant_firewall_entries(db, org_id, ws_id)
    blocks = [
        {
            "num": entry["num"],
            "target": entry["target"],
            "ip": entry["ip"],
            "timestamp": entry["timestamp"],
        }
        for entry in entries
        if entry["target"] == "DROP"
    ]
    return {"blacklist": blocks}

@router.delete("/firewall/unblock/{ip}")
async def unblock_ip(
    ip: str,
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
):
    """Remove a block from iptables."""
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    try:
        await _gated(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                     user=user.username if user else "system")
    except GateDenied as e:
        return {"status": "security_violation", "output": f"Gate denial: {e}"}

    tenant_blocks = BLOCK_HISTORY.get((org_id, ws_id))
    if tenant_blocks and ip in tenant_blocks:
        tenant_blocks.remove(ip)

    return {"status": "success", "message": f"Unblocked {ip}"}

def _resolve_blue_scan_workspace(workspace_id: Optional[str] = None) -> str:
    """Resolve active validated workspace_id for ScanResult read/write in blue_team."""
    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError("TENANT_CONTEXT_REQUIRED: Active validated TenantContext required for ScanResult access")
    ctx = get_current_tenant_context()
    if ctx is None or not getattr(ctx, "is_valid", False):
        raise ValueError("TENANT_CONTEXT_EXPIRED: Active validated TenantContext required for ScanResult access")
    ctx_ws = getattr(ctx, "workspace_id", None)
    if not ctx_ws or not isinstance(ctx_ws, str) or not ctx_ws.strip():
        raise ValueError("TENANT_WORKSPACE_REQUIRED: Active TenantContext must include a valid workspace_id")
    clean_ws = ctx_ws.strip()
    if workspace_id is not None:
        if not isinstance(workspace_id, str) or not workspace_id.strip():
            raise ValueError("TENANT_WORKSPACE_MISMATCH: Explicit workspace_id cannot be empty")
        if workspace_id.strip() != clean_ws:
            raise ValueError(
                f"CROSS_TENANT_DENIED: Explicit workspace_id ({workspace_id.strip()}) does not match active TenantContext workspace ({clean_ws})"
            )
    return clean_ws


async def discover_local_network(
    db: Session,
    username: str,
    workspace_id: Optional[str] = None,
) -> list:
    """Auto-discover neighbors via ip neigh + ip route (no sudo needed)."""
    eff_ws_id = _resolve_blue_scan_workspace(workspace_id)
    import re, hashlib, time
    seen_ips = set()
    assets = []

    # 1. ip neigh (shows recently contacted hosts — no root)
    try:
        result = await _gated(["ip", "neigh"], user=username or "system")
        stdout = result.get("stdout") or ""
        for line in stdout.splitlines():
            parts = line.split()
            if parts and re.match(r'\d+\.\d+\.\d+\.\d+', parts[0]):
                ip = parts[0]
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    assets.append({"ip": ip, "source": "ip_neigh", "mac": parts[2] if len(parts) > 2 and re.match(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}', parts[2], re.I) else None})
    except Exception:
        pass

    # 2. ip route — derive the local subnet for the TCP sweep
    try:
        result = await _gated(["ip", "route"], user=username or "system")
        stdout = result.get("stdout") or ""
        subnet = None
        for line in stdout.splitlines():
            m = re.match(r'(\d+\.\d+\.\d+)\.0/24\s+dev\s+(\S+)', line)
            if m:
                subnet = m.group(1) + ".0/24"
        if not subnet:
            for line in stdout.splitlines():
                m = re.match(r'default via \d+\.\d+\.\d+\.\d+.*src (\d+\.\d+\.\d+)\.\d+', line)
                if m:
                    subnet = m.group(1) + ".0/24"

        if subnet:
            base_ip = subnet.split('/')[0].rsplit('.', 1)[0]
            loop = asyncio.get_running_loop()
            from concurrent.futures import ThreadPoolExecutor

            def tcp_ping(ip: str):
                for port in (80, 443, 22, 8080, 445, 139, 554, 5000, 8443, 3000):
                    try:
                        import socket
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.3)
                        r = s.connect_ex((ip, port))
                        s.close()
                        if r == 0 or r == 111 or r == 113:
                            return ip
                    except Exception:
                        pass
                return None

            with ThreadPoolExecutor(max_workers=50) as pool:
                futs = []
                for i in range(1, 255):
                    ip = f"{base_ip}.{i}"
                    if ip not in seen_ips:
                        futs.append(loop.run_in_executor(pool, tcp_ping, ip))
                for fut in futs:
                    ip = await fut
                    if ip:
                        seen_ips.add(ip)
                        assets.append({"ip": ip, "source": "tcp_ping", "mac": None})
    except Exception:
        pass

    # Store as ScanResult strictly scoped to active workspace so dashboard stats stay isolated
    existing = {
        r.target
        for r in db.query(models.ScanResult).filter(models.ScanResult.workspace_id == eff_ws_id).all()
    }
    for a in assets:
        if a["ip"] not in existing:
            sr_id = hashlib.md5(f"{a['ip']}{time.time()}".encode()).hexdigest()[:12]
            sr = models.ScanResult(
                id=sr_id, workspace_id=eff_ws_id, target=a["ip"], scan_type="auto_discover",
                command="auto", output=a.get("mac") or "", username=username,
            )
            db.add(sr)
    db.commit()
    return assets

@router.get("/assets")
async def get_assets(
    force: bool = False,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Return assets discovered from scan results (workspace-isolated) + tenant-scoped network daemon."""
    org_id, eff_ws_id = _resolve_blue_tenant_scope(ctx, organization_id, workspace_id)
    try:
        eff_ws_id = _resolve_blue_scan_workspace(workspace_id or ctx.workspace_id)
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))
    from app.services.network_daemon import network_daemon

    allowed_nets = _resolve_blue_authorized_networks(
        db,
        org_id,
        eff_ws_id,
        require_whitelist=False,
    )
    tenant_devices = network_daemon.get_devices(
        organization_id=org_id,
        workspace_id=eff_ws_id,
        allowed_targets=allowed_nets,
    )
    if not tenant_devices and allowed_nets:
        try:
            await network_daemon.run_discovery_cycle(
                organization_id=org_id,
                workspace_id=eff_ws_id,
                allowed_targets=allowed_nets,
            )
            tenant_devices = network_daemon.get_devices(
                organization_id=org_id,
                workspace_id=eff_ws_id,
                allowed_targets=allowed_nets,
            )
        except Exception:
            pass

    query = db.query(models.ScanResult).filter(models.ScanResult.workspace_id == eff_ws_id)
    if user.role != "admin":
        query = query.filter(models.ScanResult.username == user.username)
    scan_results = query.all()
    assets = []
    seen = set()

    # 1. Include only tenant-scoped devices discovered by network daemon
    for d in tenant_devices:
        ip = d.get("ip")
        if ip and ip not in seen:
            seen.add(ip)
            dev_name = d.get("hostname") or f"{d.get('vendor', 'Host')} ({ip})"
            assets.append({
                "id": d.get("id", ip),
                "ip": ip,
                "mac": d.get("mac", ""),
                "name": dev_name,
                "deviceName": dev_name,
                "os": f"{d.get('vendor', '')} • {d.get('device_type', 'Node')}",
                "healthStatus": "Stealth (Firewalled)" if d.get("is_stealth") else ("Active Gateway" if d.get("is_gateway") else "Secure"),
                "riskLevel": "Low",
                "health": "Stealth" if d.get("is_stealth") else "Secure",
                "risk": "Low",
                "tool": d.get("detection_method", "network_daemon"),
                "status": d.get("status", "discovered"),
                "is_stealth": d.get("is_stealth", False),
                "is_gateway": d.get("is_gateway", False),
                "device_type": d.get("device_type", "Network Node"),
                "timestamp": d.get("last_seen"),
            })

    # 2. Merge with any stored scan results
    for s in scan_results:
        if s.target not in seen:
            seen.add(s.target)
            name = s.target.replace('.', '-')
            has_vuln = bool(getattr(s, 'vulnerabilities', None))
            assets.append({
                "id": s.id, "ip": s.target,
                "name": f"Host-{name}",
                "deviceName": f"Host-{name}",
                "os": "Linux / Host",
                "healthStatus": "Compromised" if has_vuln else "Secure",
                "riskLevel": "Critical" if has_vuln else "Low",
                "health": "Compromised" if has_vuln else "Secure",
                "risk": "Critical" if has_vuln else "Low",
                "tool": getattr(s, 'scan_type', 'unknown'),
                "status": "discovered",
                "timestamp": s.timestamp.isoformat() if s.timestamp else None,
            })

    return {"assets": assets}

@router.post("/discover")
async def force_discover(
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Force re-scan authorized workspace networks using discovery daemon and return updated assets."""
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    allowed_nets = _resolve_blue_authorized_networks(
        db,
        org_id,
        ws_id,
        require_whitelist=True,
    )
    from app.services.network_daemon import network_daemon
    await network_daemon.trigger_scan(
        organization_id=org_id,
        workspace_id=ws_id,
        allowed_targets=allowed_nets,
    )
    return await get_assets(force=True, user=user, ctx=ctx, db=db)

def _extract_first_valid_ipv4(log_text: str) -> Optional[str]:
    """Return the first syntactically valid IPv4 address from untrusted log text."""
    for candidate in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', log_text):
        try:
            return str(ipaddress.IPv4Address(candidate))
        except ipaddress.AddressValueError:
            continue
    return None


@router.post("/monitor")
async def monitor_and_quarantine(
    request: LogAnalysisRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """
    Ingest logs, track scan intensity, score threats, and emit tenant-scoped detection alerts.

    Security boundary (Phase 1.1): untrusted log input NEVER triggers host-level
    firewall commands (iptables) or subprocess execution. Host firewall blocks
    remain restricted to separately authorized administrative endpoints.
    """
    org_id, ws_id = _resolve_blue_tenant_scope(ctx)
    tenant_monitor = SCAN_MONITOR.setdefault((org_id, ws_id), {})

    log_text = request.log
    attacker_ip = _extract_first_valid_ipv4(log_text)
    if not attacker_ip:
        return {"status": "no_ip_found"}

    # 1. Track Scan Intensity in a 10-second sliding window (tenant-partitioned)
    now = datetime.now().timestamp()
    port_matches = re.findall(r'port \d+|scan|syn', log_text.lower())
    increment = len(port_matches) or 1
    entry = tenant_monitor.get(attacker_ip)
    if not entry or (now - entry["first_seen"]) >= 10:
        tenant_monitor[attacker_ip] = {"count": increment, "first_seen": now}
    else:
        entry["count"] += increment

    elapsed = now - tenant_monitor[attacker_ip]["first_seen"]
    intensity_trigger = 0 <= elapsed < 10 and tenant_monitor[attacker_ip]["count"] >= 100

    # 2. AI Threat Scoring (LiteLLM) with Graceful Degradation
    threat_score = 0
    reasoning = "High-intensity scan pattern detected."
    ai_status = "active"

    try:
        prompt = f"Analyze this log for malicious intent and return ONLY a JSON object with 'score' (0-100) and 'reasoning' (string). Log: {log_text}"
        ai_res = await ai_service.call_local_gemma(prompt)

        import json
        try:
            json_match = re.search(r'\{.*\}', ai_res.get("response", ""), re.DOTALL)
            if json_match:
                data = json.loads(json_match.group(0))
                raw_score = data.get("score", 0)
                threat_score = (
                    max(0, min(100, int(raw_score)))
                    if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool)
                    else 0
                )
                reasoning = str(data.get("reasoning", reasoning))
        except Exception:
            if "high" in ai_res.get("response", "").lower() or "malicious" in ai_res.get("response", "").lower():
                threat_score = 85
    except Exception as e:
        print(f"[!] AI Threat Scoring Unavailable (Rate Limited or Error): {e}")
        ai_status = "degraded"
        if intensity_trigger:
            threat_score = 90
            reasoning = "[HEURISTIC FALLBACK] High-intensity pattern confirmed via log metrics. AI Reasoning bypassed."
        elif len(port_matches) > 10:
            threat_score = 60
            reasoning = "[HEURISTIC FALLBACK] Moderate port activity detected. AI Reasoning bypassed."

    # 3. Detection & Alerting ONLY (no host firewall mutation)
    if intensity_trigger or threat_score >= 80:
        alert_msg = (
            f"HIGH-THREAT ACTIVITY DETECTED: {attacker_ip} "
            f"(detection only; no host firewall block applied). "
            f"Reason: {reasoning} (Threat Score: {threat_score})"
        )
        try:
            await broadcast(
                "terminal",
                {
                    "type": "threat_detected",
                    "reasoning_type": "ai" if ai_status == "active" else "heuristic",
                    "output": alert_msg,
                    "tool": "NEXUS_DEFENSE",
                    "status": "alert",
                    "blocked": False,
                },
                organization_id=org_id,
                workspace_id=ws_id,
            )
        except Exception:
            pass

        alert_id = hashlib.md5(f"detect_{ws_id}_{attacker_ip}_{now}".encode()).hexdigest()[:8]
        if db is not None:
            alert = models.Alert(
                id=alert_id,
                workspace_id=ws_id,
                severity="critical",
                type="threat_detected",
                source_ip=attacker_ip,
                description=alert_msg,
                status="new",
                auto_action=["alert_only"],
            )
            db.add(alert)
            db.commit()

        return {
            "status": "threat_detected",
            "ip": attacker_ip,
            "reason": reasoning,
            "threat_score": threat_score,
            "blocked": False,
            "firewall_action": "none",
            "alert_id": alert_id,
        }

    return {"status": "monitored", "ip": attacker_ip, "intensity": tenant_monitor[attacker_ip]["count"]}