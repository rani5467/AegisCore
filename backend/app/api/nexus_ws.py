from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from typing import List, Dict

router = APIRouter(prefix="/ws", tags=["websocket"])

class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, event_type: str, data: dict):
        message = {"event": event_type, "data": data}
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                pass

manager = ConnectionManager()

@router.websocket("/nexus")
async def nexus_websocket(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            # Keep connection alive, listen for any client intents
            data = await websocket.receive_text()
            # Handle incoming commands if necessary
    except WebSocketDisconnect:
        manager.disconnect(websocket)

async def nexus_ws_callback(event_type: str, data: dict):
    """Callback function injected into the Planner to broadcast events"""
    await manager.broadcast(event_type, data)
