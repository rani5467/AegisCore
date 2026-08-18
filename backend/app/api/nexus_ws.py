from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query
from typing import List
import asyncio
from app.core.token_validation import validate_token

router = APIRouter(prefix="/ws", tags=["websocket"])

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        async with self._lock:
            self.active_connections.append(websocket)

    async def disconnect(self, websocket: WebSocket):
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)

    async def broadcast(self, event_type: str, data: dict):
        message = {"event": event_type, "data": data}
        dead = []
        async with self._lock:
            for connection in self.active_connections:
                try:
                    await connection.send_json(message)
                except Exception:
                    dead.append(connection)
            for c in dead:
                if c in self.active_connections:
                    self.active_connections.remove(c)

manager = ConnectionManager()

@router.websocket("/nexus")
async def nexus_websocket(
    websocket: WebSocket,
    token: str = Query(default=""),
):
    _token = token
    if not _token and websocket.headers.get("sec-websocket-protocol"):
        _token = websocket.headers["sec-websocket-protocol"].split(",")[0].strip()
    if not _token or not await validate_token(_token):
        await websocket.close(code=4001)
        return
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

async def nexus_ws_callback(event_type: str, data: dict):
    """Callback function injected into the Planner to broadcast events"""
    await manager.broadcast(event_type, data)
