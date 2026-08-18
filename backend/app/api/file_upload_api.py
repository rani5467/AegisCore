from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class UploadTestRequest(BaseModel):
    target_url: str
    field_name: str = "file"


@router.post("/file-upload/test")
async def run_upload_test(req: UploadTestRequest):
    from app.services.file_upload_test import run_file_upload_test
    result = await run_file_upload_test(req.target_url, req.field_name)
    return {"result": result}


@router.post("/file-upload/prepare")
async def prepare_upload_payloads():
    from app.services.file_upload_test import prepare_upload_test_files
    result = await prepare_upload_test_files()
    return {"result": result}


@router.get("/file-upload/bypasses")
async def list_upload_bypasses():
    from app.services.file_upload_test import BYPASS_TECHNIQUES
    return {"bypasses": BYPASS_TECHNIQUES}


@router.get("/file-upload/shells")
async def list_web_shells():
    from app.services.file_upload_test import WEB_SHELLS
    return {"shells": WEB_SHELLS}
