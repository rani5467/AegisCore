import json
from app.nexus.prompts import OBSERVER_PROMPT
from app.nexus.router import generate_ai_response
from app.nexus.memory import store_evidence, store_tool_output
from app.core.config import HEXSTRIKE_LOCAL_MODEL

def extract_findings_from_output(tool: str, raw_output: str) -> list[str]:
    """Uses E2B model to extract structured findings from tool output"""
    if not raw_output or len(raw_output.strip()) == 0:
        return []
        
    # Truncate raw output to avoid context length limits
    truncated_output = raw_output[-4000:] if len(raw_output) > 4000 else raw_output
    
    prompt = OBSERVER_PROMPT.format(tool=tool, output=truncated_output)
    
    # Observer needs to be async now
    return prompt
    
    try:
        findings = json.loads(response)
        if isinstance(findings, list):
            return [str(f) for f in findings]
        elif isinstance(findings, dict) and "findings" in findings:
            return [str(f) for f in findings["findings"]]
        else:
            return []
    except json.JSONDecodeError:
        print(f"Failed to decode JSON from observer output: {response}")
        return []

async def observe(step_id: int, tool: str, command: str, output: str) -> list[str]:
    """Extract findings and store in memory"""
    # 1. Store raw output
    store_tool_output(step_id, tool, command, output)
    
    # 2. Extract intelligence
    prompt = OBSERVER_PROMPT.format(tool=tool, output=output[-4000:] if len(output) > 4000 else output)
    response = await generate_ai_response(HEXSTRIKE_LOCAL_MODEL, prompt, format_type="json")
    
    findings = []
    try:
        findings_data = json.loads(response)
        if isinstance(findings_data, list):
            findings = [str(f) for f in findings_data]
        elif isinstance(findings_data, dict) and "findings" in findings_data:
            findings = [str(f) for f in findings_data["findings"]]
    except json.JSONDecodeError:
        print(f"Failed to decode JSON from observer output: {response}")
    
    # 3. Store findings in Vector DB
    store_evidence(step_id, findings)
    
    return findings
