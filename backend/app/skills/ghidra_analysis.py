import os
import logging
from typing import Dict, Any
from app.nexus.executor import shell_exec

logger = logging.getLogger(__name__)

async def run_ghidra_analysis(binary: str, project_name: str = "hexstrike_analysis", timeout: int = 300) -> Dict[str, Any]:
    """Autonomous skill: Ghidra Headless Analysis"""
    if not os.path.exists(binary):
        return {"error": f"Binary not found: {binary}"}

    project_dir = f"/tmp/ghidra_projects/{project_name}"
    os.makedirs(project_dir, exist_ok=True)

    # Base Ghidra command for headless analysis
    command = f"analyzeHeadless {project_dir} {project_name} -import {binary} -deleteProject -postScript ExportXml.java {project_dir}/analysis.xml"
    
    logger.info(f"🔧 [SKILL] Starting Ghidra analysis on {binary}")
    result = await shell_exec(command)
    
    return {
        "stdout": result.stdout,
        "stderr": result.stderr,
        "return_code": result.return_code,
        "project_dir": project_dir,
        "xml_report": f"{project_dir}/analysis.xml" if result.return_code == 0 else None
    }
