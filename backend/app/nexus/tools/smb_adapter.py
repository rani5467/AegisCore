from app.nexus.tools.base import ToolAdapter
from typing import List

class SMBAdapter(ToolAdapter):
    name = "smbclient"
    description = "SMB client enumeration"

    def build_command(self, target: str, options: dict) -> List[str]:
        cmd = ["smbclient", "-N"] # No password
        
        if options.get("list_shares"):
            cmd.extend(["-L", target])
        else:
            share = options.get("share", "IPC$")
            cmd.append(f"\\\\{target}\\{share}")
            if options.get("run_cmd"):
                cmd.extend(["-c", options["run_cmd"]])
                
        return cmd

    def parse_output(self, raw_output: str) -> dict:
        return {"raw": raw_output}
