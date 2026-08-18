from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class AggregateRequest(BaseModel):
    text: str
    source: str
    target: str = ""

class NormalizeRequest(BaseModel):
    tool: str
    output: str
    target: str = ""

class SummaryRequest(BaseModel):
    findings_json: str = "[]"


@router.post("/vuln-aggregator/aggregate")
async def aggregate_findings(req: AggregateRequest):
    from app.services.vuln_aggregator import aggregate_findings
    result = await aggregate_findings(req.text, req.source, req.target)
    return {"result": result}


@router.post("/vuln-aggregator/normalize")
async def normalize_output(req: NormalizeRequest):
    from app.services.vuln_aggregator import normalize_tool_output
    result = await normalize_tool_output(req.tool, req.output, req.target)
    return {"result": result}


@router.post("/vuln-aggregator/summary")
async def get_summary(req: SummaryRequest):
    from app.services.vuln_aggregator import get_finding_summary
    result = await get_finding_summary(req.findings_json)
    return {"result": result}
