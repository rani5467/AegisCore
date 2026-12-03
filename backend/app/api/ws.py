import asyncio
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.core.ws_manager import (
    EventScope,
    authenticate_and_resolve_ws,
    ws_manager,
)
from app.db import session

router = APIRouter()


class ConnectedWSProxy:
    """Dynamic proxy preserving backward compatibility for code reading CONNECTED_WS."""

    def __iter__(self):
        return iter([conn.websocket for conn in ws_manager.get_all_connections()])

    def __len__(self):
        return ws_manager.active_count()

    def __contains__(self, item: Any):
        return any(conn.websocket == item for conn in ws_manager.get_all_connections())

    def append(self, item: Any):
        pass  # Managed by TenantConnectionManager

    def remove(self, item: Any):
        pass  # Managed by TenantConnectionManager


CONNECTED_WS = ConnectedWSProxy()
_ws_lock = ws_manager._lock


@router.websocket("/ws/{client_id}")
async def websocket_endpoint(
    websocket: WebSocket,
    client_id: str,
    org_id: Optional[str] = Query(default=None),
    ws_id: Optional[str] = Query(default=None),
    organization_id: Optional[str] = Query(default=None),
    workspace_id: Optional[str] = Query(default=None),
    db: Session = Depends(session.get_db),
):
    """
    Tenant-isolated WebSocket gateway for real-time telemetry, terminal output,
    and SOC events. Binds immutable TenantContext and partitions clients.

    Security Hardening:
    - Rejects access tokens supplied in query parameters (?token=).
    - Requires header-based authentication (Sec-WebSocket-Protocol or Authorization).
    - Guarantees raw JWT tokens are never echoed back in handshake response headers.
    """
    effective_org = org_id or organization_id
    effective_ws = ws_id or workspace_id

    ctx, negotiated_subprotocol, token_exp, error_reason = await authenticate_and_resolve_ws(
        websocket=websocket,
        query_org_id=effective_org,
        query_ws_id=effective_ws,
        db=db,
    )

    if error_reason:
        # 4001 for authentication failures / query token rejection, 4403 for origin / authorization failures
        close_code = 4001 if error_reason in (
            "TOKEN_REQUIRED",
            "TOKEN_INVALID",
            "USER_INACTIVE",
            "QUERY_PARAM_TOKEN_REJECTED",
        ) else 4403
        await websocket.close(code=close_code)
        return

    # Accept with clean negotiated subprotocol (never raw JWT)
    await websocket.accept(subprotocol=negotiated_subprotocol)
    await ws_manager.connect(
        websocket=websocket,
        context=ctx,
        client_id=client_id,
        gateway="ws",
        token_exp=token_exp,
    )

    try:
        while True:
            text = await websocket.receive_text()
            await ws_manager.handle_inbound_message(websocket, text)
    except (WebSocketDisconnect, RuntimeError):
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)


async def broadcast(
    event_type: Any,
    data: Optional[Dict[str, Any]] = None,
    scope: Optional[EventScope] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    target_audience: Optional[str] = None,
    target_user: Optional[str] = None,
    target_user_id: Optional[int] = None,
    target_workspace_role: Optional[str] = None,
) -> int:
    """Broadcast event securely to tenant-partitioned WebSocket clients."""
    return await ws_manager.broadcast(
        event_type=event_type,
        data=data,
        scope=scope,
        organization_id=organization_id,
        workspace_id=workspace_id,
        target_audience=target_audience,
        target_user=target_user,
        target_user_id=target_user_id,
        target_workspace_role=target_workspace_role,
    )


async def nexus_ws_callback(
    event_type: str,
    data: dict,
    scope: Optional[EventScope] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    target_audience: Optional[str] = None,
) -> int:
    """Callback for NEXUS Planner to push updates to UI subscribers."""
    return await broadcast(
        "nexus_update",
        {"event": event_type, "data": data},
        scope=scope,
        organization_id=organization_id,
        workspace_id=workspace_id,
        target_audience=target_audience,
    )
