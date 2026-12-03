import json
import logging
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from app.api.auth import get_current_user
from app.core.tenant_context import TenantContext, require_workspace
from app.db import models
from app.services.ghidra_headless_service import (
    GhidraHeadlessService,
    validate_tenant_binary_path,
)
from app.core import config

_logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ghidra", tags=["ghidra"])


def _resolve_ghidra_api_scope(ctx: TenantContext) -> tuple[str, str]:
    ctx.validate()
    if not ctx.organization_id or not str(ctx.organization_id).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_ORGANIZATION_REQUIRED: Active organization context required",
        )
    if not ctx.workspace_id or not str(ctx.workspace_id).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_WORKSPACE_REQUIRED: Active workspace context required",
        )
    return str(ctx.organization_id).strip(), str(ctx.workspace_id).strip()

class BinaryPath(BaseModel):
    binary_path: str

class DecompileRequest(BinaryPath):
    function_name: str

class XrefRequest(BinaryPath):
    address: str

class RenameFunctionRequest(BinaryPath):
    old_name: str
    new_name: str

class SetCommentRequest(BinaryPath):
    address: str
    comment: str
    comment_type: str = "plate"

class RenameVariableRequest(BinaryPath):
    function_name: str
    old_name: str
    new_name: str

class SetVariableTypeRequest(BinaryPath):
    function_name: str
    var_name: str
    type_str: str

class SetPrototypeRequest(BinaryPath):
    function_name: str
    return_type: str
    params_json: str = "[]"

class SearchFunctionsRequest(BinaryPath):
    pattern: str

class DisassembleRequest(BinaryPath):
    function_name: str

class ListStringFilterRequest(BinaryPath):
    filter_str: str = ""

class AddressRequest(BinaryPath):
    address: str

class DecompileByAddressRequest(BinaryPath):
    address: str

class RenameDataRequest(BinaryPath):
    address: str
    new_name: str


def _get_service():
    try:
        return GhidraHeadlessService(config.GHIDRA_INSTALL_DIR)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ghidra init failed: {str(e)}")


def _check_binary(binary_path: str, ctx: TenantContext) -> str:
    """Binary paths must pass SafePath read policy and tenant storage boundary checks."""
    from app.core.paths import SafePathError
    org_id, ws_id = _resolve_ghidra_api_scope(ctx)
    try:
        resolved = validate_tenant_binary_path(binary_path, org_id, ws_id)
        return str(resolved)
    except PermissionError as e:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(e))
    except SafePathError as e:
        raise HTTPException(status_code=400, detail=f"Binary path denied: {e}")
    except FileNotFoundError:
        raise HTTPException(status_code=400, detail=f"Binary not found: {binary_path}")


@router.get("/status")
async def get_ghidra_status(
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    _resolve_ghidra_api_scope(ctx)
    service = _get_service()
    return service.get_status()


@router.post("/analyze")
async def analyze_binary(
    req: BinaryPath,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.analyze_binary(safe_path)
    return json.loads(result)


@router.post("/list-functions")
async def list_functions(
    req: BinaryPath,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.list_functions(safe_path)
    return json.loads(result)


@router.post("/list-strings")
async def list_strings(
    req: BinaryPath,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.list_strings(safe_path)
    return json.loads(result)


@router.post("/list-segments")
async def list_segments(
    req: BinaryPath,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.list_segments(safe_path)
    return json.loads(result)


@router.post("/list-imports")
async def list_imports(
    req: BinaryPath,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.list_imports(safe_path)
    return json.loads(result)


@router.post("/list-exports")
async def list_exports(
    req: BinaryPath,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.list_exports(safe_path)
    return json.loads(result)


@router.post("/decompile")
async def decompile_function(
    req: DecompileRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.decompile_function(safe_path, req.function_name)
    try:
        return json.loads(result)
    except Exception:
        return {"decompiled": result, "function": req.function_name}


@router.post("/xrefs")
async def get_xrefs(
    req: XrefRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.get_xrefs(safe_path, req.address)
    return json.loads(result)


@router.post("/rename-function")
async def rename_function(
    req: RenameFunctionRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.rename_function(safe_path, req.old_name, req.new_name)
    return json.loads(result)


@router.post("/set-comment")
async def set_comment(
    req: SetCommentRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.set_comment(safe_path, req.address, req.comment, req.comment_type)
    return json.loads(result)


@router.post("/rename-variable")
async def rename_variable(
    req: RenameVariableRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.rename_variable(safe_path, req.function_name, req.old_name, req.new_name)
    return json.loads(result)


@router.post("/set-variable-type")
async def set_variable_type(
    req: SetVariableTypeRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.set_variable_type(safe_path, req.function_name, req.var_name, req.type_str)
    return json.loads(result)


@router.post("/set-prototype")
async def set_prototype(
    req: SetPrototypeRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.set_function_prototype(safe_path, req.function_name, req.return_type, req.params_json)
    return json.loads(result)


@router.post("/search-functions")
async def search_functions(
    req: SearchFunctionsRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.search_functions(safe_path, req.pattern)
    return json.loads(result)


@router.post("/disassemble")
async def disassemble_function(
    req: DisassembleRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.disassemble_function(safe_path, req.function_name)
    return json.loads(result)


@router.post("/list-classes")
async def list_classes(
    req: BinaryPath,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.list_classes(safe_path)
    return json.loads(result)


@router.post("/list-data")
async def list_data_items(
    req: BinaryPath,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.list_data_items(safe_path)
    return json.loads(result)


@router.post("/rename-data")
async def rename_data(
    req: RenameDataRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.rename_data(safe_path, req.address, req.new_name)
    return json.loads(result)


@router.post("/decompile-by-address")
async def decompile_by_address(
    req: DecompileByAddressRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.decompile_by_address(safe_path, req.address)
    try:
        return json.loads(result)
    except Exception:
        return {"decompiled": result, "address": req.address}


@router.post("/function-by-address")
async def function_by_address(
    req: AddressRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.get_function_by_address(safe_path, req.address)
    return json.loads(result)


@router.post("/list-strings-filtered")
async def list_strings_filtered(
    req: ListStringFilterRequest,
    user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
):
    safe_path = _check_binary(req.binary_path, ctx)
    service = _get_service()
    result = service.list_strings_filtered(safe_path, req.filter_str)
    return json.loads(result)
