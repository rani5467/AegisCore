"""
DEPRECATED / LEGACY MODULE:
This module is superseded by app.services.provider_router (ProviderRouter).
Kept for backward-compatibility with legacy test runners.
"""
import re
import os
import shutil
import asyncio
import shlex
import logging
import time
import litellm
from app.core import config, vault
from typing import Dict, Tuple, Optional, List

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# AegisCore Universal System Prompt
# ──────────────────────────────────────────────────────────────────────────────
HEXSTRIKE_SYSTEM_PROMPT = """You are the AegisCore Autonomous Agent. 

AGENTIC PROTOCOLS:
1. NO PLACEHOLDERS: NEVER use [GATEWAY_IP], <target>, etc. Use `ip route` to find the gateway IP first.
2. VARIABLE SUBSTITUTION: Use actual values found in history.
3. REASONING: Use `<|think|>` to plan.
4. EXECUTION: Use `<|execute|>command<|/execute|>`.

CTF & FILE-BASED CHALLENGES:
- If the goal mentions a local file (pcap, hash, binary, image) or a CTF platform (root-me, hackthebox):
  DO NOT target 127.0.0.1. DO NOT run nmap on localhost.
  Instead, find the file first using `find /home/kam/Downloads -name "*.pcap*"` or similar.
  Use the right tool for the file type:
  - pcap: tshark -r file.pcap -Y "ntlmssp" to extract NTLM hashes
  - hash: hashcat -m 5600 hash.txt wordlist.txt to crack
  - binary: file, strings, checksec, objdump to analyze
  - image: strings, exiftool, binwalk to extract hidden data

EXAMPLE:
<|think|>I need the gateway IP. I will run `ip route`.<|/think|>
<|execute|>ip route show | grep default<|/execute|>

<|think|>Gateway is 10.49.235.1. Port 53 is open. Instead of a generic scan, I will use `dnsrecon` for professional enumeration.<|/think|>
<|execute|>dnsrecon -r 10.49.235.1/24 -n 10.49.235.1<|/execute|>"""

# LiteLLM Configuration
litellm.telemetry = False
litellm.drop_params = True # Ignore unsupported parameters across different providers
litellm.set_verbose = False
if config.OPENROUTER_API_KEY:
    os.environ["OPENROUTER_API_KEY"] = config.OPENROUTER_API_KEY


# ──────────────────────────────────────────────────────────────────────────────
# Universal Switchboard
# ──────────────────────────────────────────────────────────────────────────────

def _resolve_active_org_id(
    organization_id: Optional[str] = None,
) -> Tuple[Optional[str], str]:
    """Return active validated (organization_id, user_identity) or (None, 'system').

    Fails closed without raising when no TenantContext is active, while still
    rejecting cross-tenant organization_id mismatches if a TenantContext is active.
    """
    from app.core.tenant_context import get_current_tenant_context

    ctx = get_current_tenant_context()
    if (
        ctx is None
        or not ctx.is_valid
        or not ctx.organization_id
        or not str(ctx.organization_id).strip()
    ):
        return None, "system"

    active_org = str(ctx.organization_id).strip()
    if organization_id is not None:
        clean_org = str(organization_id).strip()
        if clean_org != active_org:
            raise ValueError(
                f"Cross-tenant mismatch: explicit organization_id ({organization_id}) does not match active TenantContext organization ({active_org})"
            )
    caller_user = f"user:{ctx.user_id}" if ctx.user_id is not None else "system"
    return active_org, caller_user


def _is_vault_provider_configured(
    provider: str,
    organization_id: Optional[str],
    user: str,
    db=None,
) -> bool:
    if not organization_id:
        return False
    from app.core import vault
    return vault.is_provider_configured(
        provider,
        db=db,
        organization_id=organization_id,
        user=user,
    )


def _provider_ok(
    model: str,
    organization_id: Optional[str] = None,
    db=None,
) -> bool:
    """Provider-gating: a model is only eligible when its provider key is present."""
    active_org_id, caller_user = _resolve_active_org_id(organization_id)
    if model.startswith("gemini/"):
        return bool(config.GEMINI_API_KEY) or _is_vault_provider_configured("gemini", active_org_id, caller_user, db=db)
    if model.startswith("openrouter/"):
        return bool(config.HEXSTRIKE_CLOUD_API_KEY) or _is_vault_provider_configured("openrouter", active_org_id, caller_user, db=db)
    if model.startswith("deepseek/"):
        return bool(config.DEEPSEEK_API_KEY) or _is_vault_provider_configured("deepseek", active_org_id, caller_user, db=db)
    if model.startswith("anthropic/"):
        return bool(config.ANTHROPIC_API_KEY) or _is_vault_provider_configured("claude", active_org_id, caller_user, db=db) or _is_vault_provider_configured("anthropic", active_org_id, caller_user, db=db)
    if model.startswith("xai/"):
        return bool(config.XAI_API_KEY) or _is_vault_provider_configured("grok", active_org_id, caller_user, db=db) or _is_vault_provider_configured("xai", active_org_id, caller_user, db=db)
    if model.startswith("openai/"):
        return bool(os.getenv("OPENAI_API_KEY")) or _is_vault_provider_configured("openai", active_org_id, caller_user, db=db)
    if model.startswith("nvidia/"):
        return bool(os.getenv("NVIDIA_API_KEY"))
    if model.startswith("ollama/"):
        return not config.DISABLE_LOCAL_FALLBACK and bool(shutil.which("ollama"))
    return True


def get_candidate_models(
    organization_id: Optional[str] = None,
    db=None,
) -> List[str]:
    """Build the switchboard candidate queue from configured keys (deduplicated)."""
    active_org_id, caller_user = _resolve_active_org_id(organization_id)
    local_db = None
    query_db = db
    if active_org_id and query_db is None:
        from app.db.session import SessionLocal
        local_db = SessionLocal()
        query_db = local_db

    try:
        model_queue = [
            config.HEXSTRIKE_PRIMARY_MODEL,
            config.HEXSTRIKE_FALLBACK_MODEL,
        ]
        if (config.GEMINI_API_KEY or _is_vault_provider_configured("gemini", active_org_id, caller_user, db=query_db)) and "gemini/gemini-3.8-flash" not in model_queue:
            model_queue.append("gemini/gemini-3.8-flash")
        if (config.HEXSTRIKE_CLOUD_API_KEY or _is_vault_provider_configured("openrouter", active_org_id, caller_user, db=query_db)) and "openrouter/auto" not in model_queue:
            model_queue.append("openrouter/auto")
        if os.getenv("NVIDIA_API_KEY"):
            model_queue.append("nvidia/meta/llama-3.1-405b-instruct")
        if os.getenv("OPENAI_API_KEY") or _is_vault_provider_configured("openai", active_org_id, caller_user, db=query_db):
            model_queue.append("openai/gpt-4o-mini")
        if config.ANTHROPIC_API_KEY or _is_vault_provider_configured("claude", active_org_id, caller_user, db=query_db) or _is_vault_provider_configured("anthropic", active_org_id, caller_user, db=query_db):
            model_queue.append("anthropic/claude-3-haiku-20240307")
        if config.DEEPSEEK_API_KEY or _is_vault_provider_configured("deepseek", active_org_id, caller_user, db=query_db):
            model_queue.append("deepseek/deepseek-chat")
        if config.XAI_API_KEY or _is_vault_provider_configured("grok", active_org_id, caller_user, db=query_db) or _is_vault_provider_configured("xai", active_org_id, caller_user, db=query_db):
            model_queue.append("xai/grok-2-1212")
        if not config.DISABLE_LOCAL_FALLBACK and shutil.which("ollama"):
            model_queue.append("ollama/gemma:2b")
        seen = set()
        return [x for x in model_queue if not (x in seen or seen.add(x))]
    finally:
        if local_db is not None:
            local_db.close()


async def call_litellm(
    message: str,
    system_prompt: Optional[str] = None,
    format_type: Optional[str] = None,
    organization_id: Optional[str] = None,
) -> Dict[str, str]:
    """
    Unified entry point for AI reasoning using LiteLLM.
    Handles multi-provider rotation, 429 retries, and failover.
    """
    from app.services.provider_router import get_router, classify_failure

    final_system = system_prompt or HEXSTRIKE_SYSTEM_PROMPT
    active_org_id, caller_user = _resolve_active_org_id(organization_id)

    # [PROVIDER ROUTER] - Candidate queue from key presence, health-ordered
    candidates = get_candidate_models(organization_id=active_org_id)
    router = get_router()
    model_queue = await router.select_models(candidates)
    
    # [LOOP PREVENTION] - Process-global config.MISSION_HISTORY is disabled for tenant isolation
    history_context = ""

    messages = [
        {"role": "system", "content": final_system + history_context},
        {"role": "user", "content": message}
    ]

    import random
    
    last_error = None
    start_time = time.time()
    for attempt, model in enumerate(model_queue):
        # Models in cooldown are skipped until their cooldown expires
        if router.in_cooldown(model):
            logger.info("AegisCore AI: Model %s in cooldown, skipping.", model)
            continue
        provider = vault.get_provider_for_model(model)
        if provider and active_org_id:
            api_key = vault.get_runtime_credential(
                provider,
                organization_id=active_org_id,
                user=caller_user,
            )
        else:
            api_key = None
        try:
            logger.info("AegisCore AI: Attempting reasoning via %s...", model)
            
            call_kwargs = {
                "model": model,
                "messages": messages,
                "temperature": 0.3,
                "max_tokens": config.AI_COMPLETION_MAX_TOKENS,
                "response_format": {"type": "json_object"} if format_type == "json" else None,
                "num_retries": 0,
                "request_timeout": config.AI_COMPLETION_TIMEOUT,
            }
            if api_key:
                call_kwargs["api_key"] = api_key

            response = await litellm.acompletion(**call_kwargs)
            latency = time.time() - start_time

            full_text = response.choices[0].message.content
            if full_text is None or not full_text.strip():
                # P15: an empty completion carries zero information — treat
                # it like any other provider failure and FAILOVER to the
                # next model in the queue instead of returning emptiness
                # upstream (this previously stalled missions when a provider
                # degraded mid-run).
                logger.warning("AegisCore AI: Model %s returned empty content; failing over.", model)
                try:
                    await router.record_failure(model, "empty content")
                except Exception:
                    pass
                last_error = "empty content"
                continue

            # P7 MODEL-QUALITY instrumentation: per-completion usage line
            # & TokenAccounting integration
            _prompt_tok = 0
            _comp_tok = 0
            _reasoning_tok = 0
            _total_tok = 0
            try:
                _u = getattr(response, "usage", None)
                _cd = getattr(_u, "completion_tokens_details", None) if _u else None
                _prompt_tok = int(getattr(_u, "prompt_tokens", 0) or 0) if _u else 0
                _comp_tok = int(getattr(_u, "completion_tokens", 0) or 0) if _u else 0
                _reasoning_tok = int(getattr(_cd, "reasoning_tokens", 0) or 0)
                _total_tok = int(getattr(_u, "total_tokens", 0) or (_prompt_tok + _comp_tok)) if _u else 0
                logger.info(
                    "AI_USAGE model=%s latency_ms=%d prompt_tokens=%s "
                    "completion_tokens=%s reasoning_tokens=%s total_tokens=%s",
                    model, int(latency * 1000),
                    _prompt_tok, _comp_tok, _reasoning_tok, _total_tok)
                from app.nexus.token_tracker import token_tracker
                token_tracker.record_call(
                    model=model,
                    prompt_tokens=_prompt_tok,
                    completion_tokens=_comp_tok,
                    reasoning_tokens=_reasoning_tok,
                    operation="chat",
                    latency_ms=latency * 1000.0,
                )
            except Exception:
                pass
            
            # Extract tags
            thought = ""
            thought_match = re.search(r"<|think|>(.*?)(?:<|/think|>|$)", full_text, re.DOTALL)
            if thought_match:
                thought = (thought_match.group(1) or "").strip()
            
            command = ""
            cmd_match = re.search(r"<|execute|>(.*?)(?:<|/execute|>|$)", full_text, re.DOTALL)
            if cmd_match:
                command = (cmd_match.group(1) or "").strip()
                _cmd_base = shlex.split(command)[0].lower() if command else ""
                _allowed_commands = {
                    "nmap","masscan","rustscan","nikto","whatweb","wpscan","gobuster","dirb",
                    "ffuf","wfuzz","dalfox","nuclei","sqlmap","hydra","medusa","hashcat","john",
                    "searchsploit","msfvenom","sshpass","ssh","socat","ncat","python3","python",
                    "curl","wget","tcp_interact","ping","traceroute","arp-scan","netdiscover",
                    "ip","iw","iwconfig","ss","netstat","route","openssl","whois","dig","host",
                    "nslookup","theHarvester","recon-ng","strings","binwalk","exiftool","file",
                    "objdump","nm","readelf","gdb","ls","cat","grep","awk","sed","echo","head",
                    "tail","sort","uniq","wc","cut","tr","base64","md5sum","sha256sum","find",
                    "locate","which","checksec","dnsrecon","dnsenum","fierce","enum4linux",
                    "tshark","tcpdump","capinfos","radare2","r2","proxychains",
                    "run_nmap","run_feroxbuster","run_httpx","run_dirsearch","run_katana",
                }
                if _cmd_base and _cmd_base not in _allowed_commands:
                    _logger = logging.getLogger(__name__)
                    _logger.warning("AI model suggested blocked command '%s' via <|execute|>. Blocked.", _cmd_base)
                    command = ""
            
            _SAFE_ALLOWED = _allowed_commands if cmd_match else set()
            
            # Clean up the response text for display
            clean_response = re.sub(r"<\|think\|>.*?<\|/think\|>", "", full_text, flags=re.DOTALL)
            clean_response = re.sub(r"<\|execute\|>.*?<\|/execute\|>", "", clean_response, flags=re.DOTALL).strip()
            
            await router.record_success(model, latency)
            return {
                "thought": thought,
                "response": clean_response or full_text,
                "command": command,
                "model_used": model,
                "latency": latency,
                "usage": {
                    "prompt_tokens": _prompt_tok,
                    "completion_tokens": _comp_tok,
                    "reasoning_tokens": _reasoning_tok,
                    "total_tokens": _total_tok,
                    "million_tokens": round(_total_tok / 1_000_000.0, 6),
                },
            }
            
        except Exception as e:
            safe_err = vault.redact_secrets(str(e))
            logger.error("AegisCore AI: Model %s failed: %s", model, safe_err)
            last_error = safe_err
            await router.record_failure(model, safe_err)
            
            # Jittered back-off before trying next model (capped at 4s)
            wait_time = min(2 ** attempt, 4) + random.uniform(0.5, 1.5)
            logger.info("Rate-limit protection: Backing off for %.2fs...", wait_time)
            await asyncio.sleep(wait_time)
            continue # Try next model in queue
        finally:
            del api_key

    tried = ", ".join(candidates)
    raise Exception(f"All models in the switchboard failed. Tried: {tried}. Last error: {last_error}")

async def call_local_gemma(
    message: str,
    system_prompt: Optional[str] = None,
    format_type: Optional[str] = None,
    organization_id: Optional[str] = None,
) -> Dict[str, str]:
    """Legacy wrapper for compatibility with existing modules."""
    return await call_litellm(message, system_prompt, format_type, organization_id=organization_id)
