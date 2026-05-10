"""
HexStrike AI Core — Universal Agent (Enterprise Edition)
Powered by LiteLLM for multi-provider routing and failover.
Supports: OpenRouter, Gemini, Claude, OpenAI, NVIDIA, and Ollama.
"""
import re
import os
import asyncio
import litellm
from app.core import config
from typing import Dict, Tuple, Optional, List

# ──────────────────────────────────────────────────────────────────────────────
# HexStrike Universal System Prompt
# ──────────────────────────────────────────────────────────────────────────────
HEXSTRIKE_SYSTEM_PROMPT = """You are the HexStrike Autonomous Agent. 

AGENTIC PROTOCOLS:
1. NO PLACEHOLDERS: NEVER use [GATEWAY_IP], <target>, etc. Use `ip route` to find the gateway IP first.
2. VARIABLE SUBSTITUTION: Use actual values found in history.
3. REASONING: Use `<|think|>` to plan.
4. EXECUTION: Use `<|execute|>command<|/execute|>`.

EXAMPLE:
<|think|>I need the gateway IP. I will run `ip route`.<|/think|>
<|execute|>ip route show | grep default<|/execute|>

<|think|>Gateway is 10.49.235.1. Port 53 is open. Instead of a generic scan, I will use `dnsrecon` for professional enumeration.<|/think|>
<|execute|>dnsrecon -r 10.49.235.1/24 -n 10.49.235.1<|/execute|>"""

# LiteLLM Configuration
litellm.telemetry = False
litellm.drop_params = True # Ignore unsupported parameters across different providers

# ──────────────────────────────────────────────────────────────────────────────
# Universal Switchboard
# ──────────────────────────────────────────────────────────────────────────────

async def call_litellm(message: str, system_prompt: Optional[str] = None, format_type: Optional[str] = None) -> Dict[str, str]:
    """
    Unified entry point for AI reasoning using LiteLLM.
    Handles multi-provider rotation, 429 retries, and failover.
    """
    final_system = system_prompt or HEXSTRIKE_SYSTEM_PROMPT
    
    # Priority List for Models (Cloud-First for 8GB RAM)
    model_queue = [
        config.HEXSTRIKE_PRIMARY_MODEL,
        config.HEXSTRIKE_FALLBACK_MODEL
    ]
    
    # ──────────────────────────────────────────────────────────────────────────
    # [MISSION RESILIENCE] - Add Safety Net Models
    # ──────────────────────────────────────────────────────────────────────────
    
    # OpenRouter Smart Router (Handles many free models)
    if config.HEXSTRIKE_CLOUD_API_KEY:
        model_queue.append("openrouter/auto")
        model_queue.append("openrouter/google/gemini-2.0-flash-exp:free")

    # Only add others if keys are actually present
    if os.getenv("NVIDIA_API_KEY"):
        model_queue.append("nvidia/meta/llama-3.1-405b-instruct")
    
    if os.getenv("OPENAI_API_KEY"):
        model_queue.append("openai/gpt-4o-mini")
        
    if config.ANTHROPIC_API_KEY:
        model_queue.append("anthropic/claude-3-haiku-20240307")
    
    if config.DEEPSEEK_API_KEY:
        model_queue.append("deepseek/deepseek-chat")
    
    # Add Ollama if local fallback is not strictly disabled (Last Resort)
    if not config.DISABLE_LOCAL_FALLBACK:
        model_queue.append("ollama/gemma:2b")
        
    # [ULTIMATE FAILOVER] - Try to use any available free model via OpenRouter
    if config.HEXSTRIKE_CLOUD_API_KEY and "openrouter/auto" not in model_queue:
        model_queue.append("openrouter/auto")

    # Deduplicate while preserving order
    seen = set()
    model_queue = [x for x in model_queue if not (x in seen or seen.add(x))]

    # [LOOP PREVENTION] - Track recent history to prevent "Ghosting"
    history_context = ""
    if hasattr(config, 'MISSION_HISTORY') and config.MISSION_HISTORY:
        recent = config.MISSION_HISTORY[-5:] # Last 5 commands
        history_context = "\nRECENT MISSION HISTORY (DO NOT REPEAT THESE):\n" + "\n".join([f"- {h}" for h in recent])

    messages = [
        {"role": "system", "content": final_system + history_context},
        {"role": "user", "content": message}
    ]

    last_error = None
    for model in model_queue:
        try:
            print(f"[*] HexStrike AI: Attempting reasoning via {model}...")
            
            # LiteLLM handles the complex key mapping and URL translation
            response = await litellm.acompletion(
                model=model,
                messages=messages,
                temperature=0.3,
                max_tokens=2048,
                response_format={"type": "json_object"} if format_type == "json" else None,
                num_retries=2 # Automatic retry on 429
            )
            
            full_text = response.choices[0].message.content
            if full_text is None:
                full_text = ""
                print(f"[!] HexStrike AI: Model {model} returned empty content.")
            
            # Extract tags
            thought = ""
            thought_match = re.search(r"<|think|>(.*?)(?:<|/think|>|$)", full_text, re.DOTALL)
            if thought_match:
                thought = (thought_match.group(1) or "").strip()
            
            command = ""
            cmd_match = re.search(r"<|execute|>(.*?)(?:<|/execute|>|$)", full_text, re.DOTALL)
            if cmd_match:
                command = (cmd_match.group(1) or "").strip()
            
            # Clean up the response text for display
            clean_response = re.sub(r"<\|think\|>.*?<\|/think\|>", "", full_text, flags=re.DOTALL)
            clean_response = re.sub(r"<\|execute\|>.*?<\|/execute\|>", "", clean_response, flags=re.DOTALL).strip()
            
            return {
                "thought": thought,
                "response": clean_response or full_text,
                "command": command,
                "model_used": model
            }
            
        except Exception as e:
            print(f"[!] HexStrike AI: Model {model} failed: {str(e)}")
            last_error = e
            continue # Try next model in queue

    raise Exception(f"All models in the switchboard failed. Last error: {last_error}")

async def call_local_gemma(message: str, system_prompt: Optional[str] = None, format_type: Optional[str] = None) -> Dict[str, str]:
    """Legacy wrapper for compatibility with existing modules."""
    return await call_litellm(message, system_prompt, format_type)
