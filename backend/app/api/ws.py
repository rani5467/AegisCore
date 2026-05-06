import json
from datetime import datetime
from typing import List
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter()

CONNECTED_WS: List[WebSocket] = []

@router.websocket("/ws/{client_id}")
async def websocket_endpoint(websocket: WebSocket, client_id: str):
    await websocket.accept()
    CONNECTED_WS.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in CONNECTED_WS:
            CONNECTED_WS.remove(websocket)

async def broadcast(event_type: str, data: dict):
    """Broadcast event to all connected WebSocket clients"""
    msg = json.dumps({"type": event_type, "data": data, "ts": datetime.now().isoformat()})
    dead = []
    for ws in CONNECTED_WS:
        try:
            await ws.send_text(msg)
        except:
            dead.append(ws)
    for ws in dead:
        if ws in CONNECTED_WS:
            CONNECTED_WS.remove(ws)

async def nexus_ws_callback(event_type: str, data: dict):
    """Callback for NEXUS Planner to push updates to the UI"""
    await broadcast("nexus_update", {"event": event_type, "data": data})
