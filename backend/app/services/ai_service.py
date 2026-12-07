"""Legacy tactical AI helper retained for non-NEXUS API routes.

Maintains tenant-scoped evidence injection while delegating inference to
``local_gemma_agent.call_local_gemma`` (backed by ``ProviderRouter``).
"""
from typing import Dict
from app.services import ctf_logger, local_gemma_agent

SOC_SYSTEM_PROMPT = """Tu es CyberAI 'Pro' Strategic Lead, un système agentique autonome intégrant AIRecon et Kali MCP.

PROTOCOLES DE MISSION :
1. RECON : Analyse systématique avant toute action.
2. ANALYSIS : Utilise <|think|> pour évaluer les vulnérabilités détectées.
3. RÈGLE DES 80% : Ne propose ou n'exécute une exploitation que si tu justifies d'une probabilité de succès d'au moins 80% basée sur des preuves concrètes (CVE, versions, configurations).
4. EXPLOIT : Utilise les outils Kali MCP (nmap, sqlmap, metasploit) via <|execute|>.

COMMUNICATION :
- Réponds en français technique.
- Documente chaque phase (Phase Eval) avant de passer à la suivante.
- Toutes les trouvailles sont enregistrées dans le journal d'indices (evidence_log.md)."""


async def call_local_gemma(message: str) -> Dict:
    """Native Local Gemma Entry Point with Tenant-Scoped Evidence Injection."""
    recent_evidence = []
    try:
        recent_evidence = ctf_logger.get_recent_evidence(limit=5)
    except ValueError as e:
        msg = str(e)
        if "CROSS_TENANT_DENIED" in msg or "MISMATCH" in msg or "EXPIRED" in msg:
            raise
        # When no active workspace TenantContext is bound (e.g., unscoped or org-only calls),
        # inject zero evidence rather than falling back to a shared/legacy log.
        recent_evidence = []
    evidence_context = "\n".join(recent_evidence) if recent_evidence else "None"
    
    enriched_message = f"--- EVIDENCE LOG ---\n{evidence_context}\n\nUser Question: {message}"
    
    return await local_gemma_agent.call_local_gemma(enriched_message)
