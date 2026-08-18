from fastapi import APIRouter, Depends
from pydantic import BaseModel
from app.core.deps import require_user

router = APIRouter(dependencies=[Depends(require_user)])

class ProfileRequest(BaseModel):
    goal: str
    target: str = ""


@router.post("/decision/profile")
async def profile_target(req: ProfileRequest):
    from app.services.decision_engine import profile_target, get_tactical_recommendations, score_complexity
    ttype = profile_target(req.goal, req.target)
    recommendations = get_tactical_recommendations(req.goal, req.target)
    complexity = score_complexity(req.goal)
    return {
        "target_type": ttype.value,
        "recommendations": recommendations,
        "complexity_score": complexity,
    }


@router.post("/decision/recommendations")
async def get_recommendations(req: ProfileRequest):
    from app.services.decision_engine import get_tactical_recommendations
    return get_tactical_recommendations(req.goal, req.target)


@router.post("/decision/complexity")
async def get_complexity(body: dict):
    from app.services.decision_engine import score_complexity
    score = score_complexity(body.get("goal", ""))
    return {"complexity_score": score}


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
