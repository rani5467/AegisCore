from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class ProfileRequest(BaseModel):
    goal: str
    target: str = ""

class DecisionExportRequest(BaseModel):
    profile: dict
    format: str = "markdown"

class EvaluateRequest(BaseModel):
    goal: str = ""
    target: str = ""
    scan_output: str = ""


@router.get("/decision/status")
async def decision_status():
    from app.services.decision_engine import get_decision_engine_status
    return get_decision_engine_status()


@router.post("/decision/profile")
async def profile_target_endpoint(req: ProfileRequest):
    from app.services.decision_engine import get_tactical_recommendations
    recs = get_tactical_recommendations(req.goal, req.target)
    res = dict(recs)
    res["recommendations"] = recs
    return res


@router.post("/decision/recommendations")
async def get_recommendations(req: ProfileRequest):
    from app.services.decision_engine import get_tactical_recommendations
    return get_tactical_recommendations(req.goal, req.target)


@router.post("/decision/complexity")
async def get_complexity(body: dict):
    from app.services.decision_engine import score_complexity
    score = score_complexity(body.get("goal", ""))
    return {"complexity_score": score}


@router.post("/decision/evaluate")
async def decision_evaluate(req: EvaluateRequest):
    from app.services.decision_engine import get_tactical_recommendations
    from app.services.decision_engine_pro import build_profile_from_scan
    import json

    effective_goal = req.goal or "Target security assessment"
    base_recs = get_tactical_recommendations(effective_goal, req.target)

    scan_profile = None
    detected_tech = []
    if req.scan_output:
        scan_profile = json.loads(build_profile_from_scan(req.scan_output, req.target))
        detected_tech = scan_profile.get("detected_technologies", [])
        if scan_profile.get("classified_type") and scan_profile["classified_type"] != "unknown":
            base_recs = get_tactical_recommendations(scan_profile["classified_type"] + " " + effective_goal, req.target)

    result = dict(base_recs)
    result["detected_technologies"] = detected_tech
    if scan_profile:
        result["scan_profile"] = scan_profile
    return result


@router.post("/decision/export")
async def decision_export(req: DecisionExportRequest, format: str = "markdown"):
    from app.services.decision_engine import generate_decision_report
    fmt = format or req.format or "markdown"
    content = generate_decision_report(req.profile, format=fmt)
    if fmt == "markdown":
        return Response(content=content, media_type="text/markdown; charset=utf-8")
    return {"status": "success", "report": content}


# ── Pro Engine endpoints (add-on, non-breaking) ─────────

class TechnologyDetectRequest(BaseModel):
    text: str

class OptimizeParamsRequest(BaseModel):
    tool: str
    target_type: str = "default"
    extra_context: str = ""

class AttackChainRequest(BaseModel):
    target_type: str = "web_server"

class ScanProfileRequest(BaseModel):
    scan_output: str
    target: str = ""


@router.post("/decision/detect-tech")
async def decision_detect_tech(req: TechnologyDetectRequest):
    from app.services.decision_engine_pro import detect_technologies
    import json
    result = json.loads(detect_technologies(req.text))
    return {"technologies": result}


@router.get("/decision/tech-signatures")
async def decision_tech_signatures():
    from app.services.decision_engine_pro import list_technology_signatures
    import json
    result = json.loads(list_technology_signatures())
    return {"signatures": result}


@router.post("/decision/optimize-params")
async def decision_optimize_params(req: OptimizeParamsRequest):
    from app.services.decision_engine_pro import optimize_parameters
    result = optimize_parameters(req.tool, req.target_type, req.extra_context)
    return {"optimized_params": result}


@router.get("/decision/param-presets")
async def decision_param_presets():
    from app.services.decision_engine_pro import list_parameter_presets
    import json
    result = json.loads(list_parameter_presets())
    return {"presets": result}


@router.post("/decision/build-chain")
async def decision_build_chain(req: AttackChainRequest):
    from app.services.decision_engine_pro import build_attack_chain
    import json
    result = json.loads(build_attack_chain(req.target_type))
    return {"chain": result}


@router.get("/decision/chains")
async def decision_chains():
    from app.services.decision_engine_pro import list_attack_chains
    import json
    result = json.loads(list_attack_chains())
    return {"chains": result}


@router.post("/decision/profile-from-scan")
async def decision_profile_from_scan(req: ScanProfileRequest):
    from app.services.decision_engine_pro import build_profile_from_scan
    import json
    result = json.loads(build_profile_from_scan(req.scan_output, req.target))
    return {"profile": result}


@router.get("/decision/available-types")
async def decision_available_types():
    from app.services.decision_engine_pro import available_target_types
    import json
    result = json.loads(available_target_types())
    return result
