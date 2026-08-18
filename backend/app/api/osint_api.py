from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class OSINTLookupRequest(BaseModel):
    source: str
    query: str

class OSINTDomainRequest(BaseModel):
    domain: str

class OSINTSourceCheck(BaseModel):
    source: str


@router.post("/osint/lookup")
async def osint_lookup(req: OSINTLookupRequest):
    from app.services.osint_suite import run_osint_lookup
    result = await run_osint_lookup(req.source, req.query)
    return {"result": result}


@router.post("/osint/full")
async def osint_full(req: OSINTDomainRequest):
    from app.services.osint_suite import run_osint_full
    result = await run_osint_full(req.domain)
    return {"result": result}


@router.get("/osint/sources")
async def list_osint_sources():
    from app.services.osint_suite import OSINTManager
    mgr = OSINTManager()
    return {"sources": {name: mgr.check_source(name) for name in ["shodan", "censys", "hibp", "crtsh", "hunterio", "builtwith"]}}


@router.post("/osint/check-source")
async def check_osint_source(req: OSINTSourceCheck):
    from app.services.osint_suite import OSINTManager
    mgr = OSINTManager()
    return mgr.check_source(req.source)


@router.post("/osint/crtsh")
async def osint_crtsh(req: OSINTDomainRequest):
    import shlex
    from app.core.url_policy import fetch_with_policy, SSRFError
    from app.services.osint_suite import OSINTManager
    mgr = OSINTManager()
    cmds = mgr.generate_commands("crtsh", req.domain)
    outputs = []
    for cmd in cmds:
        try:
            # Use the SSRF-policy fetch (P1-C) instead of curl through a shell.
            cmd_tokens = cmd.split()
            url = cmd_tokens[cmd_tokens.index("-s") + 1].strip("'\"") if "-s" in cmd_tokens else cmd.strip("'\"")
            result = await fetch_with_policy(url, method="GET", timeout=20)
            outputs.append({"command": cmd, "output": result["body"][:3000]})
        except SSRFError as e:
            outputs.append({"command": cmd, "output": f"SSRF policy: {e}"})
        except Exception as e:
            outputs.append({"command": cmd, "output": str(e)})
    return {"results": outputs}
