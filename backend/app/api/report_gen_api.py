from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class GenerateReportRequest(BaseModel):
    findings_json: str = "[]"
    title: str = "Security Assessment Report"
    fmt: str = "md"

class EvidenceReportRequest(BaseModel):
    evidence_log_path: str = ""


@router.post("/report/generate")
async def generate_report(req: GenerateReportRequest):
    from app.services.report_generator import generate_report
    result = await generate_report(req.findings_json, req.title, req.fmt)
    return {"result": result}


@router.post("/report/evidence")
async def generate_evidence_report(req: EvidenceReportRequest):
    from app.services.report_generator import generate_evidence_report
    result = await generate_evidence_report(req.evidence_log_path)
    return {"result": result}


@router.get("/report/list")
async def list_reports():
    from app.services.report_generator import list_reports
    return {"reports": list_reports()}
