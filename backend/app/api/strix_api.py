from app.core.rate_limiter import limiter
from fastapi import APIRouter, Request, Request, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from app.core.deps import require_role

router = APIRouter(dependencies=[Depends(require_role("admin"))])

class ProxyListRequest(BaseModel):
    filter_str: Optional[str] = None
    page: int = 1
    page_size: int = 50
    sort_by: str = "timestamp"
    sort_order: str = "desc"

class ProxyViewRequest(BaseModel):
    req_id: str
    part: str = "request"

class ProxySendRequest(BaseModel):
    method: str
    url: str
    headers: Optional[dict] = None
    body: str = ""
    timeout: int = 30

class ProxyRepeatRequest(BaseModel):
    req_id: str
    modifications: Optional[dict] = None

class ProxySitemapRequest(BaseModel):
    page: int = 1
    page_size: int = 30

class PythonExecuteRequest(BaseModel):
    code: str
    session_id: Optional[str] = None
    timeout: int = 30

class PythonCreateSessionRequest(BaseModel):
    session_id: Optional[str] = None
    initial_code: Optional[str] = None
    timeout: int = 30

class PythonCloseRequest(BaseModel):
    session_id: Optional[str] = None

class TodoCreateRequest(BaseModel):
    title: str
    description: Optional[str] = None
    priority: str = "normal"

class TodoListRequest(BaseModel):
    status: Optional[str] = None
    priority: Optional[str] = None

class TodoUpdateRequest(BaseModel):
    todo_id: str
    title: Optional[str] = None
    description: Optional[str] = None
    priority: Optional[str] = None
    status: Optional[str] = None

class TodoIdRequest(BaseModel):
    todo_id: str

@router.post("/strix/proxy/list-requests")
@limiter.limit("60/minute")
async def strix_proxy_list(req: ProxyListRequest, request: Request):
    from app.services.strix_service import proxy_list_requests
    return proxy_list_requests(req.filter_str, req.page, req.page_size, req.sort_by, req.sort_order)

@router.post("/strix/proxy/view-request")
@limiter.limit("60/minute")
async def strix_proxy_view(req: ProxyViewRequest, request: Request):
    from app.services.strix_service import proxy_view_request
    return proxy_view_request(req.req_id, req.part)

@router.post("/strix/proxy/send-request")
@limiter.limit("60/minute")
async def strix_proxy_send(req: ProxySendRequest, request: Request):
    raise HTTPException(status_code=410, detail="strix/proxy/send-request has been disabled for security (removed SSRF surface)")

@router.post("/strix/proxy/repeat-request")
@limiter.limit("60/minute")
async def strix_proxy_repeat(req: ProxyRepeatRequest, request: Request):
    raise HTTPException(status_code=410, detail="strix/proxy/repeat-request has been disabled for security (removed SSRF surface)")

@router.post("/strix/proxy/clear-requests")
@limiter.limit("60/minute")
async def strix_proxy_clear(request: Request):
    from app.services.strix_service import proxy_clear_requests
    return proxy_clear_requests()

@router.post("/strix/proxy/sitemap")
@limiter.limit("60/minute")
async def strix_proxy_sitemap(req: ProxySitemapRequest, request: Request):
    from app.services.strix_service import proxy_list_sitemap
    return proxy_list_sitemap(req.page, req.page_size)

@router.post("/strix/proxy/sitemap-entry")
@limiter.limit("60/minute")
async def strix_proxy_sitemap_entry(req: ProxyViewRequest, request: Request):
    from app.services.strix_service import proxy_view_sitemap_entry
    return proxy_view_sitemap_entry(req.req_id)

@router.post("/strix/python/create-session")
@limiter.limit("60/minute")
async def strix_python_create(req: PythonCreateSessionRequest, request: Request):
    raise HTTPException(status_code=410, detail="Strix Python execution has been disabled for security (removed remote code execution surface)")

@router.post("/strix/python/execute")
@limiter.limit("60/minute")
async def strix_python_execute(req: PythonExecuteRequest, request: Request):
    raise HTTPException(status_code=410, detail="Strix Python execution has been disabled for security (removed remote code execution surface)")

@router.post("/strix/python/close-session")
@limiter.limit("60/minute")
async def strix_python_close(req: PythonCloseRequest, request: Request):
    raise HTTPException(status_code=410, detail="Strix Python execution has been disabled for security (removed remote code execution surface)")

@router.get("/strix/python/sessions")
@limiter.limit("60/minute")
async def strix_python_sessions(request: Request):
    raise HTTPException(status_code=410, detail="Strix Python execution has been disabled for security (removed remote code execution surface)")

@router.post("/strix/todo/create")
@limiter.limit("60/minute")
async def strix_todo_create(req: TodoCreateRequest, request: Request):
    from app.services.strix_service import todo_create
    return todo_create(req.title, req.description, req.priority)

@router.post("/strix/todo/list")
@limiter.limit("60/minute")
async def strix_todo_list(req: TodoListRequest, request: Request):
    from app.services.strix_service import todo_list
    return todo_list(req.status, req.priority)

@router.post("/strix/todo/update")
@limiter.limit("60/minute")
async def strix_todo_update(req: TodoUpdateRequest, request: Request):
    from app.services.strix_service import todo_update
    return todo_update(req.todo_id, req.title, req.description, req.priority, req.status)

@router.post("/strix/todo/mark-done")
@limiter.limit("60/minute")
async def strix_todo_mark_done(req: TodoIdRequest, request: Request):
    from app.services.strix_service import todo_mark_done
    return todo_mark_done(req.todo_id)

@router.post("/strix/todo/mark-pending")
@limiter.limit("60/minute")
async def strix_todo_mark_pending(req: TodoIdRequest, request: Request):
    from app.services.strix_service import todo_mark_pending
    return todo_mark_pending(req.todo_id)

@router.post("/strix/todo/delete")
@limiter.limit("60/minute")
async def strix_todo_delete(req: TodoIdRequest, request: Request):
    from app.services.strix_service import todo_delete
    return todo_delete(req.todo_id)
