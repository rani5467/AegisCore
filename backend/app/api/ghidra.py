import os
import json
import logging
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from typing import Optional
from app.api.auth import get_current_user
from app.db import models
from app.services.ghidra_headless_service import GhidraHeadlessService
from app.core import config

_logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ghidra", tags=["ghidra"])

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


def _check_binary(binary_path: str):
    """Binary paths must pass the SafePath read policy (P1-D)."""
    from app.core.paths import check_operation, SafePathError
    try:
        check_operation(binary_path, "read")
    except SafePathError as e:
        raise HTTPException(status_code=400, detail=f"Binary path denied: {e}")
    if not os.path.exists(binary_path):
        raise HTTPException(status_code=400, detail=f"Binary not found: {binary_path}")


@router.post("/analyze")
async def analyze_binary(req: BinaryPath, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.analyze_binary(req.binary_path)
    return json.loads(result)


@router.post("/list-functions")
async def list_functions(req: BinaryPath, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.list_functions(req.binary_path)
    return json.loads(result)


@router.post("/list-strings")
async def list_strings(req: BinaryPath, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.list_strings(req.binary_path)
    return json.loads(result)


@router.post("/list-segments")
async def list_segments(req: BinaryPath, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.list_segments(req.binary_path)
    return json.loads(result)


@router.post("/list-imports")
async def list_imports(req: BinaryPath, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.list_imports(req.binary_path)
    return json.loads(result)


@router.post("/list-exports")
async def list_exports(req: BinaryPath, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.list_exports(req.binary_path)
    return json.loads(result)


@router.post("/decompile")
async def decompile_function(req: DecompileRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.decompile_function(req.binary_path, req.function_name)
    return json.loads(result)


@router.post("/xrefs")
async def get_xrefs(req: XrefRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.get_xrefs(req.binary_path, req.address)
    return json.loads(result)


@router.post("/rename-function")
async def rename_function(req: RenameFunctionRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.rename_function(req.binary_path, req.old_name, req.new_name)
    return json.loads(result)


@router.post("/set-comment")
async def set_comment(req: SetCommentRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.set_comment(req.binary_path, req.address, req.comment, req.comment_type)
    return json.loads(result)


@router.post("/rename-variable")
async def rename_variable(req: RenameVariableRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.rename_variable(req.binary_path, req.function_name, req.old_name, req.new_name)
    return json.loads(result)


@router.post("/set-variable-type")
async def set_variable_type(req: SetVariableTypeRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.set_variable_type(req.binary_path, req.function_name, req.var_name, req.type_str)
    return json.loads(result)


@router.post("/set-prototype")
async def set_prototype(req: SetPrototypeRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.set_function_prototype(req.binary_path, req.function_name, req.return_type, req.params_json)
    return json.loads(result)


@router.post("/search-functions")
async def search_functions(req: SearchFunctionsRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.search_functions(req.binary_path, req.pattern)
    return json.loads(result)


@router.post("/disassemble")
async def disassemble_function(req: DisassembleRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.disassemble_function(req.binary_path, req.function_name)
    return json.loads(result)


@router.post("/list-classes")
async def list_classes(req: BinaryPath, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.list_classes(req.binary_path)
    return json.loads(result)


@router.post("/list-data")
async def list_data_items(req: BinaryPath, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.list_data_items(req.binary_path)
    return json.loads(result)


@router.post("/rename-data")
async def rename_data(req: RenameDataRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.rename_data(req.binary_path, req.address, req.new_name)
    return json.loads(result)


@router.post("/decompile-by-address")
async def decompile_by_address(req: DecompileByAddressRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.decompile_by_address(req.binary_path, req.address)
    return json.loads(result)


@router.post("/function-by-address")
async def function_by_address(req: AddressRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.get_function_by_address(req.binary_path, req.address)
    return json.loads(result)


@router.post("/list-strings-filtered")
async def list_strings_filtered(req: ListStringFilterRequest, user: models.User = Depends(get_current_user)):
    _check_binary(req.binary_path)
    service = _get_service()
    result = service.list_strings_filtered(req.binary_path, req.filter_str)
    return json.loads(result)
