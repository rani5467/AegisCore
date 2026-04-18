from app.nexus.tools.base import ToolAdapter
from typing import List

class NmapAdapter(ToolAdapter):
    name = "nmap"
    description = "Network mapping tool"

    def build_command(self, target: str, options: dict) -> List[str]:
        cmd = ["nmap"]
        if options.get("version_detection"):
            cmd.append("-sV")
        if options.get("default_scripts"):
            cmd.append("-sC")
        if options.get("ports"):
            cmd.extend(["-p", options["ports"]])
        cmd.append(target)
        return cmd

    def parse_output(self, raw_output: str) -> dict:
        # Note: In NEXUS, the global E2B Observer typically handles unformatted output.
        # This adapter is for structured programmatic usage if needed.
        return {"raw": raw_output}
