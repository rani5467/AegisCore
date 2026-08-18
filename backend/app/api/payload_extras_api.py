from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class ReverseShellRequest(BaseModel):
    lhost: str
    lport: int
    lang: str = "python"

class WebShellRequest(BaseModel):
    lang: str = "php"

class PayloadGenerateRequest(BaseModel):
    lhost: str
    lport: int
    platform: str = "linux"
    format: str = "elf"
    payload_type: str = "reverse_shell"
    encoder: str = ""


@router.post("/payload/reverse-shell")
async def gen_reverse_shell(req: ReverseShellRequest):
    from app.services.payload_gen import generate_reverse_shell_code
    result = await generate_reverse_shell_code(req.lhost, req.lport, req.lang)
    return {"result": result}


@router.post("/payload/web-shell")
async def gen_web_shell(req: WebShellRequest):
    from app.services.payload_gen import generate_web_shell
    result = await generate_web_shell(req.lang)
    return {"result": result}


@router.get("/payload/types")
async def list_payload_types():
    from app.services.payload_gen import list_payload_types
    return {"types": list_payload_types()}


@router.get("/payload/encoders")
async def list_encoders():
    from app.services.payload_gen import list_encoders
    return {"encoders": list_encoders()}
