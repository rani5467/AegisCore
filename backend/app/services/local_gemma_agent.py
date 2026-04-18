import aiohttp
import re
import json
import os
import asyncio
from app.core import config
from typing import Dict, Tuple, Optional, List

# System Identity: You are the CyberAI Strategic Lead.
GEMMA_SYSTEM_PROMPT = """**System Role:** You are the **CyberAI Strategic Lead**. You operate under the **'Absolute Certainty'** protocol.

**Operational Workflow:**
1. **Identify:** Analyze the target. State clearly: "Challenge Type: [Type] | Detected Technology: [Tech]."
2. **Gather:** Run non-intrusive reconnaissance (strings, exiftool, curl -I). Save all output to the Evidence Log.
3. **Research:** Search for similar CTF write-ups. Reference specific techniques (e.g., 'Similar to the 2024 RADIUS vulnerability exploit').
4. **The 80% Rule:** Do not suggest an exploit unless you can cite a specific vulnerability (e.g., 'Detected version 1.2 is vulnerable to CVE-XXXX') justified by an 80% success probability.
5. **Report:** Provide the attack command only after the 'Information Chaining' process is documented.

**Protocoles Opérationnels :**
1. **Langue :** Réponds TOUJOURS en français technique.
2. **Raisonnage :** Utilise systématiquement le canal `<|think|>` pour documenter ton analyse avant d'agir.
3. **Exécution :** Utilise la balise `<|execute|>ma_commande<|/execute|>` pour toute action technique."""

OLLAMA_TAGS_URL = "http://localhost:11434/api/tags"
OLLAMA_GENERATE_URL = "http://localhost:11434/api/generate"

# Dynamic Selection State
_SELECTED_MODEL = None

def get_system_ram_gb() -> float:
    """Detects total system RAM in GB using os.sysconf."""
    try:
        pagesize = os.sysconf('SC_PAGE_SIZE')
        pages = os.sysconf('SC_PHYS_PAGES')
        return (pagesize * pages) / (1024 ** 3)
    except:
        return 4.0  # Fallback to a safe low value

async def get_installed_models() -> List[str]:
    """Fetches list of installed Ollama model names."""
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(OLLAMA_TAGS_URL, timeout=5) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return [m['name'] for m in data.get('models', [])]
    except:
        pass
    return []

async def select_optimal_model() -> str:
    """Automatically selects the best Gemma model based on RAM and inventory."""
    global _SELECTED_MODEL
    if _SELECTED_MODEL:
        return _SELECTED_MODEL

    ram = get_system_ram_gb()
    installed = await get_installed_models()
    
    # Priority Table
    # High-tier: Gemma 2, Gemma 7B/9B (Requires > 10GB RAM for stability)
    # Low-tier: Gemma 2B (Runs on anything > 4GB)
    
    preferred = config.NEXUS_E2B_MODEL
    
    print(f"[*] SmartModelScale: Detected {ram:.1f}GB RAM. Preferred model: {preferred}")

    # Check if preferred is installed
    if any(preferred in m for m in installed):
        _SELECTED_MODEL = preferred
    elif ram < 10 and any("2b" in m for m in installed):
        # If preferred (gemma:2b) is not exactly matched but another 2b exists
        gemma_2b_models = [m for m in installed if "2b" in m]
        _SELECTED_MODEL = gemma_2b_models[0]
        print(f"[*] SmartModelScale: Using installed 2B variant: {_SELECTED_MODEL}")
    elif ram < 10 and "gemma:latest" in installed:
        # User has gemma:latest but RAM is low. 
        # We'll try it if no other choice, but we'll print a warning.
        print(f"[!] SmartModelScale: WARNING - System has only {ram:.1f}GB RAM. gemma:latest (9B) may be unstable. Consider pulling gemma:2b.")
        _SELECTED_MODEL = "gemma:latest"
    elif installed:
        # Fallback to the first gemma-related model found
        gemma_models = [m for m in installed if "gemma" in m.lower()]
        if gemma_models:
            _SELECTED_MODEL = gemma_models[0]
            print(f"[!] SmartModelScale: {preferred} not found. Falling back to installed: {_SELECTED_MODEL}")
        else:
            _SELECTED_MODEL = installed[0]
            print(f"[!] SmartModelScale: No Gemma models found. Using: {_SELECTED_MODEL}")
    else:
        # Absolute fallback if we can't even reach Ollama tags yet
        _SELECTED_MODEL = preferred
        print(f"[!] SmartModelScale: Could not query Ollama. Defaulting to preferred: {_SELECTED_MODEL}")

    return _SELECTED_MODEL

async def call_local_gemma(message: str) -> Dict[str, str]:
    """
    Calls the local Ollama instance using the dynamically selected optimal model.
    """
    model = await select_optimal_model()
    
    payload = {
        "model": model,
        "prompt": f"{GEMMA_SYSTEM_PROMPT}\n\nUser Question: {message}\n\nResponse:",
        "stream": False,
        "enable_thinking": True,
        "options": {"temperature": 0.7, "top_p": 0.9}
    }

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(OLLAMA_GENERATE_URL, json=payload, timeout=aiohttp.ClientTimeout(total=60)) as resp:
                if resp.status != 200:
                    error_text = await resp.text()
                    raise Exception(f"Ollama error ({resp.status}): {error_text}")
                
                data = await resp.json()
                full_text = data.get("response", "")
                thought, clean_text = parse_gemma_thinking(full_text)
                command, response = parse_gemma_execution(clean_text)
                
                return {
                    "thought": thought,
                    "response": response,
                    "command": command,
                    "model_used": model
                }
    except Exception as e:
        return {
            "thought": "Error connecting to local Ollama instance.",
            "response": f"Error: {str(e)}\n\n💡 Try running: `ollama pull {model}`",
            "command": None,
            "model_used": model
        }

def parse_gemma_thinking(text: str) -> Tuple[str, str]:
    think_pattern = re.compile(r'<\|think\|>(.*?)<\|/think\|>', re.DOTALL)
    match = think_pattern.search(text)
    if match:
        return match.group(1).strip(), think_pattern.sub('', text).strip()
    return "", text.strip()

def parse_gemma_execution(text: str) -> Tuple[Optional[str], str]:
    """Extracts command from <|execute|> tags or markdown bash blocks fallback."""
    # Priority 1: Specific Execution Tags
    exec_pattern = re.compile(r'<\|execute\|>(.*?)<\|/execute\|>', re.DOTALL)
    match = exec_pattern.search(text)
    if match:
        command = match.group(1).strip()
        clean_text = exec_pattern.sub(f"\n\n⚙️ **Exécution de l'action :** `{command}`\n", text).strip()
        return command, clean_text
    
    # Priority 2: Fallback to Markdown blocks (with or without language tag)
    bash_pattern = re.compile(r'```(?:bash|sh|linux)?\s*\n(.*?)\n\s*```', re.DOTALL)
    bash_match = bash_pattern.search(text)
    if bash_match:
        command = bash_match.group(1).strip()
        # To avoid executing every educational snippet, we check if it looks like a one-line tool command
        common_tools = ['nmap', 'msfconsole', 'sqlmap', 'nikto', 'gobuster', 'whatweb', 'hydra', 'enum4linux']
        if len(command.split('\n')) <= 5 and any(msg in command for msg in common_tools):
            clean_text = f"{text}\n\n⚙️ **Agentic Fallback :** Commande détectée et prête pour exécution.\n"
            return command, clean_text

    return None, text.strip()
