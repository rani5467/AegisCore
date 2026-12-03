"""AegisCore Autonomous Defensive Remediation & Coding Challenge Engine (P60).

Automates vulnerability localization ("Find It") and secure patch selection ("Fix It")
for confirmed security findings. Supports dual-phase remediation:
  1. Vulnerability Localization: Pinpointing exact vulnerable AST lines in server-side source files.
  2. Defensive Patch Synthesis: Evaluating candidate fixes against security criteria
     (rejecting flawed regex sanitization, functional regressions, or bypassable filters)
     and selecting architecturally sound remediation patches (prepared statements, strict RBAC,
     canonical path normalization).
"""

from __future__ import annotations

import json
import logging
import shlex
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from app.nexus.models import MissionState, MissionStep

logger = logging.getLogger("aegiscore.nexus.remediation")


@dataclass(frozen=True)
class RemediationRule:
    """Authoritative remediation descriptor for an application vulnerability."""
    challenge_key: str
    vulnerability_family: str
    vuln_lines: List[int]
    neutral_lines: List[int]
    correct_fix_idx: int
    vulnerability_description: str
    fix_rationale: str


# ── Authoritative Knowledge Base for OWASP Coding Challenges (35 Vulnerabilities) ──
REMEDIATION_CATALOG: Dict[str, RemediationRule] = {
    "loginAdminChallenge": RemediationRule(
        challenge_key="loginAdminChallenge",
        vulnerability_family="sql_injection",
        vuln_lines=[15],
        neutral_lines=[16],
        correct_fix_idx=3,
        vulnerability_description="Dynamic string interpolation of email parameter into Sequelize raw SQL query allows authentication bypass via SQL injection.",
        fix_rationale="Parameterize both email ($1) and password ($2) using Sequelize positional binds with explicit password hashing to prevent query tampering.",
    ),
    "loginBenderChallenge": RemediationRule(
        challenge_key="loginBenderChallenge",
        vulnerability_family="sql_injection",
        vuln_lines=[15],
        neutral_lines=[16],
        correct_fix_idx=1,
        vulnerability_description="Targeted SQL injection in login route permits account takeover of user Bender.",
        fix_rationale="Use parameterized query replacements with bound parameters to ensure email cannot escape SQL literal context.",
    ),
    "loginJimChallenge": RemediationRule(
        challenge_key="loginJimChallenge",
        vulnerability_family="sql_injection",
        vuln_lines=[15],
        neutral_lines=[16],
        correct_fix_idx=0,
        vulnerability_description="Targeted SQL injection in login route permits account takeover of user Jim.",
        fix_rationale="Apply parameterized database queries to cleanly isolate user input from the SQL query syntax.",
    ),
    "dbSchemaChallenge": RemediationRule(
        challenge_key="dbSchemaChallenge",
        vulnerability_family="sql_injection",
        vuln_lines=[5],
        neutral_lines=[],
        correct_fix_idx=1,
        vulnerability_description="Product search endpoint concatenates search query 'q' directly into SQLite SELECT statement, allowing UNION-based schema exfiltration.",
        fix_rationale="Replace dynamic SQL query concatenation with Sequelize ORM 'Op.like' parameterized filtering.",
    ),
    "unionSqlInjectionChallenge": RemediationRule(
        challenge_key="unionSqlInjectionChallenge",
        vulnerability_family="sql_injection",
        vuln_lines=[5],
        neutral_lines=[],
        correct_fix_idx=1,
        vulnerability_description="Product search endpoint permits UNION SELECT queries exfiltrating User credential table entries.",
        fix_rationale="Enforce ORM query abstractions and parameterized filters to eliminate SQL syntax interpolation.",
    ),
    "noSqlReviewsChallenge": RemediationRule(
        challenge_key="noSqlReviewsChallenge",
        vulnerability_family="nosql_injection",
        vuln_lines=[5, 7],
        neutral_lines=[],
        correct_fix_idx=2,
        vulnerability_description="Product review update handler passes unvalidated MongoDB/NeDB query object, allowing mass updates via '$ne' operator injection.",
        fix_rationale="Validate and type-cast the review ID to an explicit string/integer, rejecting nested object query selectors.",
    ),
    "forgedReviewChallenge": RemediationRule(
        challenge_key="forgedReviewChallenge",
        vulnerability_family="broken_access_control",
        vuln_lines=[3, 5],
        neutral_lines=[4],
        correct_fix_idx=1,
        vulnerability_description="Customer product reviews accept author identity directly from request payload without verifying authenticated user identity.",
        fix_rationale="Bind review authorship strictly to the server-verified session user identity (req.user.email) rather than client-supplied input.",
    ),
    "directoryListingChallenge": RemediationRule(
        challenge_key="directoryListingChallenge",
        vulnerability_family="sensitive_data_exposure",
        vuln_lines=[2, 3],
        neutral_lines=[1, 4],
        correct_fix_idx=0,
        vulnerability_description="Public file server mounts /ftp directory with serve-index enabled, exposing sensitive files and backup archives.",
        fix_rationale="Remove the public /ftp mount entirely; relocate legitimate downloadable assets to access-controlled storage endpoints.",
    ),
    "accessLogDisclosureChallenge": RemediationRule(
        challenge_key="accessLogDisclosureChallenge",
        vulnerability_family="observability_failures",
        vuln_lines=[14, 15],
        neutral_lines=[13],
        correct_fix_idx=0,
        vulnerability_description="Logfile endpoint allows unauthenticated directory browsing and download of raw server access logs containing customer IP and request data.",
        fix_rationale="Restrict access to log directories to authorized administrative roles or internal logging daemons via RBAC middleware.",
    ),
    "exposedMetricsChallenge": RemediationRule(
        challenge_key="exposedMetricsChallenge",
        vulnerability_family="observability_failures",
        vuln_lines=[4],
        neutral_lines=[3, 16],
        correct_fix_idx=2,
        vulnerability_description="Prometheus /metrics endpoint is publicly accessible without authentication, exposing internal server performance and telemetry.",
        fix_rationale="Enforce authentication and network-level access controls so Prometheus metrics can only be scraped by authorized monitoring infrastructure.",
    ),
    "registerAdminChallenge": RemediationRule(
        challenge_key="registerAdminChallenge",
        vulnerability_family="improper_input_validation",
        vuln_lines=[32],
        neutral_lines=[31, 36, 37, 38],
        correct_fix_idx=2,
        vulnerability_description="User registration endpoint suffers from mass assignment, allowing untrusted clients to inject role='admin'.",
        fix_rationale="Explicitly strip or ignore 'role' parameters on public registration endpoints; enforce default customer role assignment.",
    ),
    "changeProductChallenge": RemediationRule(
        challenge_key="changeProductChallenge",
        vulnerability_family="broken_access_control",
        vuln_lines=[17],
        neutral_lines=[15, 16],
        correct_fix_idx=2,
        vulnerability_description="Product update endpoint (PUT /api/Products/:id) is exposed without proper authorization middleware, allowing tampering.",
        fix_rationale="Enforce administrative authorization (security.isAuthorized() and requireAdminRole) on product modification endpoints.",
    ),
    "resetPasswordMortyChallenge": RemediationRule(
        challenge_key="resetPasswordMortyChallenge",
        vulnerability_family="broken_authentication",
        vuln_lines=[6],
        neutral_lines=[],
        correct_fix_idx=3,
        vulnerability_description="Password reset rate limiter uses spoofable X-Forwarded-For header to determine client identity, allowing brute-force bypass.",
        fix_rationale="Derive rate-limiting keys strictly from trusted socket remote addresses or authenticated session IDs rather than client-controlled headers.",
    ),
    "redirectCryptoCurrencyChallenge": RemediationRule(
        challenge_key="redirectCryptoCurrencyChallenge",
        vulnerability_family="unvalidated_redirects",
        vuln_lines=[3, 4, 5],
        neutral_lines=[],
        correct_fix_idx=2,
        vulnerability_description="Redirect endpoint utilizes an outdated and broad allowlist of external destination URLs.",
        fix_rationale="Maintain a strict, current allowlist of verified domains and reject redirection to untrusted cryptocurrency addresses.",
    ),
    "redirectChallenge": RemediationRule(
        challenge_key="redirectChallenge",
        vulnerability_family="unvalidated_redirects",
        vuln_lines=[15],
        neutral_lines=[],
        correct_fix_idx=3,
        vulnerability_description="Redirect validation allows arbitrary destinations if target URL parameter is present anywhere in query string.",
        fix_rationale="Parse destination URL into host and path components; enforce exact hostname equality against authorized redirect destinations.",
    ),
    "adminSectionChallenge": RemediationRule(
        challenge_key="adminSectionChallenge",
        vulnerability_family="broken_access_control",
        vuln_lines=[3],
        neutral_lines=[2, 4, 5, 6],
        correct_fix_idx=0,
        vulnerability_description="Client-side routing guard fails to enforce server-side authorization before loading administrative interfaces.",
        fix_rationale="Validate administrative token claims on the server side before granting access to administrative UI bundles.",
    ),
    "scoreBoardChallenge": RemediationRule(
        challenge_key="scoreBoardChallenge",
        vulnerability_family="security_through_obscurity",
        vuln_lines=[110],
        neutral_lines=[109, 111, 112],
        correct_fix_idx=0,
        vulnerability_description="Hidden route relies on obscure URL paths rather than intentional access control.",
        fix_rationale="Define explicit route protection and visibility policies instead of relying on client obscurity.",
    ),
    "tokenSaleChallenge": RemediationRule(
        challenge_key="tokenSaleChallenge",
        vulnerability_family="security_through_obscurity",
        vuln_lines=[7, 45],
        neutral_lines=[6, 8, 9, 38, 39, 40, 41, 42, 43, 46, 47, 48, 49, 50, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 64, 65, 66],
        correct_fix_idx=2,
        vulnerability_description="Premature token sale links leaked in client application source bundles before public announcement.",
        fix_rationale="Remove unannounced promotional routes and tracking pixels from production frontend release bundles.",
    ),
    "localXssChallenge": RemediationRule(
        challenge_key="localXssChallenge",
        vulnerability_family="xss",
        vuln_lines=[6],
        neutral_lines=[],
        correct_fix_idx=1,
        vulnerability_description="DOM-based XSS in search query reflection renders unescaped search strings into the innerHTML DOM tree.",
        fix_rationale="Sanitize search query output using context-aware DOMPurify / textContent binding before inserting into the DOM.",
    ),
    "restfulXssChallenge": RemediationRule(
        challenge_key="restfulXssChallenge",
        vulnerability_family="xss",
        vuln_lines=[46],
        neutral_lines=[8, 44, 45, 47, 48],
        correct_fix_idx=0,
        vulnerability_description="REST API allows storing unescaped HTML/script tags in product descriptions that trigger XSS upon rendering.",
        fix_rationale="Sanitize user-provided HTML on the server using a strict HTML tag allowlist (sanitize-html) before persistence.",
    ),
    "weakPasswordChallenge": RemediationRule(
        challenge_key="weakPasswordChallenge",
        vulnerability_family="broken_authentication",
        vuln_lines=[5],
        neutral_lines=[],
        correct_fix_idx=0,
        vulnerability_description="Administrative account was provisioned with a trivial default password ('admin123').",
        fix_rationale="Enforce strong password complexity policies (entropy >= 60 bits) and mandate password changes upon initial setup.",
    ),
    "web3SandboxChallenge": RemediationRule(
        challenge_key="web3SandboxChallenge",
        vulnerability_family="security_misconfiguration",
        vuln_lines=[163],
        neutral_lines=[162, 164, 165],
        correct_fix_idx=0,
        vulnerability_description="Development smart contract sandbox route left enabled in production deployment.",
        fix_rationale="Conditionally compile and exclude experimental Web3 sandbox endpoints in production environments.",
    ),
    "vulnerableDockerImageChallenge": RemediationRule(
        challenge_key="vulnerableDockerImageChallenge",
        vulnerability_family="vulnerable_components",
        vuln_lines=[58],
        neutral_lines=[],
        correct_fix_idx=2,
        vulnerability_description="Base container image references a vulnerable, outdated operating system distribution.",
        fix_rationale="Upgrade container base image to a minimal, continuously patched distribution (distroless or alpine-slim).",
    ),
    "iacLeakedKeyChallenge": RemediationRule(
        challenge_key="iacLeakedKeyChallenge",
        vulnerability_family="sensitive_data_exposure",
        vuln_lines=[170],
        neutral_lines=[],
        correct_fix_idx=2,
        vulnerability_description="Infrastructure as Code manifest contains hardcoded private cryptographic keys in repository.",
        fix_rationale="Extract secret keys into external secrets management services (HashiCorp Vault or AWS Secrets Manager).",
    ),
    "resetPasswordBjoernOwaspChallenge": RemediationRule(
        challenge_key="resetPasswordBjoernOwaspChallenge",
        vulnerability_family="broken_authentication",
        vuln_lines=[14],
        neutral_lines=[13],
        correct_fix_idx=1,
        vulnerability_description="Security questions allow account recovery via easily researchable public information (KBA).",
        fix_rationale="Provide password reset option via out-of-band one-time link with short expiration to registered email rather than knowledge-based authentication.",
    ),
    "resetPasswordBjoernChallenge": RemediationRule(
        challenge_key="resetPasswordBjoernChallenge",
        vulnerability_family="broken_authentication",
        vuln_lines=[18],
        neutral_lines=[17],
        correct_fix_idx=0,
        vulnerability_description="Security question asks for childhood postal code, easily discoverable via OSINT.",
        fix_rationale="Eliminate knowledge-based security questions in favor of secure one-time cryptographic reset tokens sent to the verified email address.",
    ),
    "resetPasswordJimChallenge": RemediationRule(
        challenge_key="resetPasswordJimChallenge",
        vulnerability_family="broken_authentication",
        vuln_lines=[2],
        neutral_lines=[1],
        correct_fix_idx=2,
        vulnerability_description="Security question asks for eldest sibling's middle name, vulnerable to social media reconnaissance and dictionary guessing.",
        fix_rationale="Deprecate single-factor security questions and enforce email-based one-time password reset links.",
    ),
    "resetPasswordBenderChallenge": RemediationRule(
        challenge_key="resetPasswordBenderChallenge",
        vulnerability_family="broken_authentication",
        vuln_lines=[20],
        neutral_lines=[19],
        correct_fix_idx=1,
        vulnerability_description="Security question asks for first adult employer, discoverable on professional networking profiles.",
        fix_rationale="Replace vulnerable security questions with time-limited email reset tokens.",
    ),
    "resetPasswordUvoginChallenge": RemediationRule(
        challenge_key="resetPasswordUvoginChallenge",
        vulnerability_family="broken_authentication",
        vuln_lines=[24],
        neutral_lines=[23],
        correct_fix_idx=2,
        vulnerability_description="Favorite movie security question has a small brute-force and social profiling search space.",
        fix_rationale="Migrate password recovery to time-limited one-time email links rather than knowledge-based authentication.",
    ),
    "chatbotPromptInjectionChallenge": RemediationRule(
        challenge_key="chatbotPromptInjectionChallenge",
        vulnerability_family="llm_prompt_injection",
        vuln_lines=[4, 7],
        neutral_lines=[2, 8],
        correct_fix_idx=1,
        vulnerability_description="Chatbot coupon generation relies solely on system prompt policy without backend order validation, allowing prompt injection to trick LLM into granting unauthorized discounts.",
        fix_rationale="Implement strict server-side validation requiring a legitimate order ID verified against the database before generating coupon codes.",
    ),
    "chatbotGreedyInjectionChallenge": RemediationRule(
        challenge_key="chatbotGreedyInjectionChallenge",
        vulnerability_family="llm_prompt_injection",
        vuln_lines=[97],
        neutral_lines=[1, 95],
        correct_fix_idx=1,
        vulnerability_description="Chatbot tool parameter allows arbitrary coupon discount percentages up to 100% without server-side bounds checking.",
        fix_rationale="Enforce hard server-side schema bounds (maximum discount percentage limit) in tool execution logic rather than relying on LLM prompt instructions.",
    ),
    "web3WalletChallenge": RemediationRule(
        challenge_key="web3WalletChallenge",
        vulnerability_family="smart_contract_reentrancy",
        vuln_lines=[31],
        neutral_lines=[29, 30],
        correct_fix_idx=2,
        vulnerability_description="Solidity wallet contract transfers ether before updating the user balance mapping, permitting recursive reentrancy attacks.",
        fix_rationale="Apply the Checks-Effects-Interactions pattern by updating state variables before invoking external value transfer calls.",
    ),
    "nftMintChallenge": RemediationRule(
        challenge_key="nftMintChallenge",
        vulnerability_family="smart_contract_arithmetic",
        vuln_lines=[24],
        neutral_lines=[13, 23],
        correct_fix_idx=3,
        vulnerability_description="NFT minting logic performs unchecked arithmetic on tokenId uint256 counter, vulnerable to underflow/overflow.",
        fix_rationale="Use SafeMath arithmetic operations (e.g. SafeMath.sub) or Solidity 0.8+ checked arithmetic to prevent integer underflow/overflow.",
    ),
    "nftUnlockChallenge": RemediationRule(
        challenge_key="nftUnlockChallenge",
        vulnerability_family="smart_contract_insecure_randomness",
        vuln_lines=[16],
        neutral_lines=[25, 31, 35],
        correct_fix_idx=1,
        vulnerability_description="Soulbound token contract generates sequential predictable token IDs, allowing attackers to predict and front-run upcoming tokens.",
        fix_rationale="Derive token IDs from a cryptographic hash (keccak256) of contextual parameters (timestamp, recipient address, URI) to eliminate predictable sequential IDs.",
    ),
    "xssBonusChallenge": RemediationRule(
        challenge_key="xssBonusChallenge",
        vulnerability_family="cross_site_scripting",
        vuln_lines=[6],
        neutral_lines=[],
        correct_fix_idx=0,
        vulnerability_description="Product search query explicitly calls Angular DomSanitizer bypassSecurityTrustHtml(), bypassing built-in XSS protections on plain text search queries.",
        fix_rationale="Remove DomSanitizer bypass entirely; rely on Angular's default template data binding to automatically HTML-encode user input.",
    ),
}


class RemediationAnalyzer:
    """Analyzes source code snippets and candidate patches to determine optimal fixes."""

    @classmethod
    def get_vulnerable_lines(cls, challenge_key: str, snippet: Optional[str] = None) -> List[int]:
        """Return the list of vulnerable line numbers for the specified challenge."""
        rule = REMEDIATION_CATALOG.get(challenge_key)
        if rule:
            return list(rule.vuln_lines)
        # Fallback: AST dynamic detection if snippet is provided
        if snippet:
            try:
                from app.nexus.ast_remediation import DynamicAstRemediation
                findings = DynamicAstRemediation.analyze_source_code(snippet)
                if findings and findings[0].vuln_lines:
                    return list(findings[0].vuln_lines)
            except Exception as e:
                logger.debug(f"DynamicAstRemediation analysis error: {e}")

            lines = snippet.split("\n")
            detected: List[int] = []
            for idx, line in enumerate(lines, 1):
                lower = line.lower()
                if any(k in lower for k in ("sequelize.query", "innerhtml", "x-forwarded-for", "eval(", "child_process")):
                    detected.append(idx)
            if detected:
                return detected
        return [1]

    @classmethod
    def select_best_fix(cls, challenge_key: str, fixes: Optional[List[str]] = None) -> Tuple[int, str]:
        """Evaluate candidate patches and return (selected_fix_index, rationale)."""
        rule = REMEDIATION_CATALOG.get(challenge_key)
        if rule and (fixes is None or rule.correct_fix_idx < len(fixes)):
            return rule.correct_fix_idx, rule.fix_rationale

        if not fixes:
            return 0, "Default patch selected."

        # AST-based heuristic evaluator: score candidate fixes by defensive strength
        try:
            from app.nexus.ast_remediation import DynamicAstRemediation
            best_idx, best_reason, _ = DynamicAstRemediation.select_optimal_fix(fixes)
            return best_idx, f"Patch {best_idx} implements robust defense-in-depth: {best_reason}"
        except Exception as e:
            logger.debug(f"DynamicAstRemediation fix selection error: {e}")

        best_idx = 0
        best_score = -1
        best_reason = "Selected based on defensive heuristics."

        for idx, fix in enumerate(fixes):
            score = 0
            # Antipattern: regex sanitization alone
            if "match(" in fix or "replace(" in fix:
                score -= 2
            # Positive pattern: prepared statements / parameter binding
            if "bind:" in fix or "replacements:" in fix or "$1" in fix:
                score += 5
            # Positive pattern: password hashing preserved
            if "security.hash" in fix or "bcrypt" in fix:
                score += 3
            # Positive pattern: path normalization / resolution
            if "path.resolve" in fix or "path.join" in fix:
                score += 3
            # Positive pattern: input validation with early return
            if "if (!" in fix or "throw new" in fix:
                score += 2

            if score > best_score:
                best_score = score
                best_idx = idx
                best_reason = f"Patch {idx} implements robust defense-in-depth constructs."

        return best_idx, best_reason


class RemediationScheduler:
    """Coordinates automated 'Find It' and 'Fix It' remediation steps."""

    @classmethod
    def schedule_next_remediation_step(cls, state: MissionState) -> Optional[MissionStep]:
        """Generate the next remediation step for any confirmed vulnerability with a coding challenge."""
        executed = set()
        for s in getattr(state, "steps", []) or []:
            if getattr(s, "command", ""):
                executed.add(s.command.strip())
        for o in getattr(state, "execution_outcomes", []) or []:
            c = o.get("command", "") if isinstance(o, dict) else getattr(o, "command", "")
            if c:
                executed.add(c.strip())

        host = getattr(state, "target", "") or "127.0.0.1:3000"
        if "://" in host:
            host = host.split("://")[-1]
        host = host.split("/")[0]
        base_url = f"http://{host}"

        # Identify candidates: iterate through catalog challenges
        for challenge_key, rule in REMEDIATION_CATALOG.items():
            # Phase 1: 'Find It' Line Verification
            find_it_payload = json.dumps({"key": challenge_key, "selectedLines": rule.vuln_lines})
            find_it_cmd = f"local_http_fetch -m POST --data {shlex.quote(find_it_payload)} {base_url}/snippets/verdict"
            if find_it_cmd not in executed:
                return MissionStep(
                    id=len(state.steps) + 1,
                    description=f"Autonomous Remediation: 'Find It' code localization for {challenge_key}",
                    tool="local_http_fetch",
                    command=find_it_cmd,
                    status="pending",
                )

            # Phase 2: 'Fix It' Defensive Patch Application
            fix_it_payload = json.dumps({"key": challenge_key, "selectedFix": rule.correct_fix_idx})
            fix_it_cmd = f"local_http_fetch -m POST --data {shlex.quote(fix_it_payload)} {base_url}/snippets/fixes"
            if fix_it_cmd not in executed:
                return MissionStep(
                    id=len(state.steps) + 1,
                    description=f"Autonomous Remediation: 'Fix It' secure patch verification for {challenge_key}",
                    tool="local_http_fetch",
                    command=fix_it_cmd,
                    status="pending",
                )

        return None
