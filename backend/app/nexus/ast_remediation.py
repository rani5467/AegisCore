"""AegisCore AST-Based Dynamic Remediation Engine.

Provides autonomous source code vulnerability analysis, line localization,
and defensive patch evaluation across arbitrary repositories without relying
on hardcoded challenge catalogs:
1. Python AST Analyzer: Uses native `ast` module to detect SQLi, command injection, and insecure deserialization.
2. JavaScript / TypeScript Semantic Analyzer: Detects raw SQL interpolation, unvalidated ORM assignments, and traversal.
3. Autonomous Line Localization: Dynamically identifies vulnerable and neutral line ranges.
4. Heuristic Patch Evaluator: Evaluates and scores candidate defensive patches based on prepared statements,
   strong hashing, and authorization controls.
"""
from __future__ import annotations

import ast
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

# Vulnerability Types
VULN_SQLI = "sql_injection"
VULN_COMMAND_INJECTION = "command_injection"
VULN_DESERIALIZATION = "insecure_deserialization"
VULN_WEAK_CRYPTO = "weak_cryptography"
VULN_PATH_TRAVERSAL = "path_traversal"
VULN_XSS = "cross_site_scripting"
VULN_IDOR = "idor_missing_authorization"
VULN_MASS_ASSIGNMENT = "insecure_mass_assignment"
VULN_UNKNOWN = "unknown_vulnerability"


@dataclass
class VulnerabilityFinding:
    """Represents a dynamically identified source code vulnerability."""
    vuln_type: str
    vuln_lines: List[int]
    neutral_lines: List[int] = field(default_factory=list)
    confidence: float = 0.85
    description: str = ""
    recommendation: str = ""
    detected_symbol: str = ""


class _PythonASTVisitor(ast.NodeVisitor):
    """AST visitor traversing Python code to detect common vulnerability patterns."""

    def __init__(self):
        super().__init__()
        self.findings: List[VulnerabilityFinding] = []

    def visit_Call(self, node: ast.Call):
        # 1. SQL Injection via raw execute/raw with string formatting or f-strings
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        if func_name in ("execute", "raw", "raw_query", "executemany"):
            if node.args:
                arg0 = node.args[0]
                # Check f-string: ast.JoinedStr
                if isinstance(arg0, ast.JoinedStr):
                    lines = list(range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1))
                    self.findings.append(
                        VulnerabilityFinding(
                            vuln_type=VULN_SQLI,
                            vuln_lines=lines,
                            description=f"Raw SQL query formatted with f-string in {func_name}()",
                            recommendation="Use parameterized queries with prepared placeholders (?, %s, :param)",
                            detected_symbol=func_name,
                        )
                    )
                # Check % or + string formatting: ast.BinOp
                elif isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Mod, ast.Add)):
                    lines = list(range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1))
                    self.findings.append(
                        VulnerabilityFinding(
                            vuln_type=VULN_SQLI,
                            vuln_lines=lines,
                            description=f"Raw SQL query formatted with string concatenation/interpolation in {func_name}()",
                            recommendation="Use parameterized queries instead of binary operators",
                            detected_symbol=func_name,
                        )
                    )

        # 2. Command Injection via subprocess or os.system
        if func_name in ("system", "popen"):
            lines = list(range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1))
            self.findings.append(
                VulnerabilityFinding(
                    vuln_type=VULN_COMMAND_INJECTION,
                    vuln_lines=lines,
                    description=f"Potentially unsafe shell execution via os.{func_name}()",
                    recommendation="Use subprocess.run() with shell=False and argument arrays",
                    detected_symbol=func_name,
                )
            )
        elif func_name in ("Popen", "run", "call", "check_output"):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    lines = list(range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1))
                    self.findings.append(
                        VulnerabilityFinding(
                            vuln_type=VULN_COMMAND_INJECTION,
                            vuln_lines=lines,
                            description=f"Command execution with shell=True in subprocess.{func_name}()",
                            recommendation="Disable shell=True and pass command arguments as a list",
                            detected_symbol=func_name,
                        )
                    )

        # 3. Insecure Deserialization via pickle or yaml
        if func_name in ("loads", "load"):
            module_name = ""
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                module_name = node.func.value.id

            if module_name == "pickle":
                lines = list(range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1))
                self.findings.append(
                    VulnerabilityFinding(
                        vuln_type=VULN_DESERIALIZATION,
                        vuln_lines=lines,
                        description="Insecure deserialization of untrusted data via pickle.loads()",
                        recommendation="Use safe serialization formats like JSON or Protocol Buffers",
                        detected_symbol="pickle.loads",
                    )
                )

        # 4. Weak Cryptography (MD5/SHA1)
        if func_name in ("md5", "sha1"):
            lines = list(range(node.lineno, getattr(node, "end_lineno", node.lineno) + 1))
            self.findings.append(
                VulnerabilityFinding(
                    vuln_type=VULN_WEAK_CRYPTO,
                    vuln_lines=lines,
                    description=f"Weak cryptographic hash algorithm hashlib.{func_name}()",
                    recommendation="Use SHA-256/SHA-512 or modern password hashing (bcrypt, argon2)",
                    detected_symbol=f"hashlib.{func_name}",
                )
            )

        self.generic_visit(node)


class DynamicAstRemediation:
    """Target-agnostic dynamic code analysis and heuristic patch selection."""

    @classmethod
    def analyze_source_code(
        cls,
        code: str,
        filename: str = "",
    ) -> List[VulnerabilityFinding]:
        """Analyze source code dynamically and return vulnerability findings with line numbers."""
        findings: List[VulnerabilityFinding] = []
        is_python = filename.endswith(".py") or ("def " in code and "import " in code)

        if is_python:
            try:
                tree = ast.parse(code)
                visitor = _PythonASTVisitor()
                visitor.visit(tree)
                findings.extend(visitor.findings)
            except Exception as e:
                logger.debug(f"Python AST parse error: {e}")

        # JavaScript / TypeScript / Generic semantic regex scanner
        js_findings = cls._scan_javascript_semantics(code)
        findings.extend(js_findings)

        return findings

    @classmethod
    def _scan_javascript_semantics(cls, code: str) -> List[VulnerabilityFinding]:
        """Scan JavaScript/TypeScript source code line by line for critical patterns."""
        findings: List[VulnerabilityFinding] = []
        lines = code.splitlines()
        req_vars: Set[str] = set()

        for idx, line in enumerate(lines, 1):
            line_str = line.strip()

            # Track variable assignments originating from user input (req.params, req.query, req.body)
            m_var = re.search(r"(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*req\.(?:params|query|body)", line)
            if m_var:
                req_vars.add(m_var.group(1))

            # 1. SQL Injection via sequelize.query or db.query with string concatenation or interpolation
            if any(k in line for k in ("sequelize.query", "db.query", "pool.query", "connection.query", "sqlite3.all")):
                if "${" in line or " + " in line or "%s" in line:
                    # Look ahead for multi-line queries
                    end_idx = idx
                    for fwd in range(idx, min(len(lines), idx + 5)):
                        if ";" in lines[fwd - 1] or ")" in lines[fwd - 1]:
                            end_idx = fwd
                            break
                    vuln_range = list(range(idx, end_idx + 1))
                    neutral_range = [max(1, idx - 1), min(len(lines), end_idx + 1)]
                    findings.append(
                        VulnerabilityFinding(
                            vuln_type=VULN_SQLI,
                            vuln_lines=vuln_range,
                            neutral_lines=[n for n in neutral_range if n not in vuln_range],
                            description="SQL query constructed via string concatenation or template literal",
                            recommendation="Use parameterized queries with replacement bindings or prepared options",
                            detected_symbol="sequelize.query",
                        )
                    )

            # 2. Path Traversal via sendFile, readFile, or path.join with req.params or tainted variables
            if any(k in line for k in ("sendFile", "readFile", "createReadStream")):
                if any(k in line for k in ("req.params", "req.query", "req.body")) or any(v in line for v in req_vars):
                    findings.append(
                        VulnerabilityFinding(
                            vuln_type=VULN_PATH_TRAVERSAL,
                            vuln_lines=[idx],
                            neutral_lines=[max(1, idx - 1), min(len(lines), idx + 1)],
                            description="Direct file system access using unsanitized user request parameters",
                            recommendation="Sanitize file paths with path.basename() or validate against an allowlist",
                            detected_symbol="sendFile",
                        )
                    )

            # 3. Weak Cryptography via crypto.createHash('md5')
            if "createHash('md5')" in line or 'createHash("md5")' in line or "createHash('sha1')" in line:
                findings.append(
                    VulnerabilityFinding(
                        vuln_type=VULN_WEAK_CRYPTO,
                        vuln_lines=[idx],
                        neutral_lines=[max(1, idx - 1), min(len(lines), idx + 1)],
                        description="Insecure hashing algorithm (MD5/SHA1) detected",
                        recommendation="Use strong modern hashing functions such as bcrypt, argon2, or SHA-256",
                        detected_symbol="crypto.createHash",
                    )
                )

            # 4. Command Injection via child_process.exec
            if any(k in line for k in ("exec(", "execSync(")) and ("${" in line or " + " in line):
                findings.append(
                    VulnerabilityFinding(
                        vuln_type=VULN_COMMAND_INJECTION,
                        vuln_lines=[idx],
                        neutral_lines=[max(1, idx - 1), min(len(lines), idx + 1)],
                        description="Unsafe command execution with concatenated parameters in exec()",
                        recommendation="Use execFile or spawn with argument arrays without shell interpolation",
                        detected_symbol="child_process.exec",
                    )
                )

            # 5. Mass Assignment / Prototype Pollution via Object.assign(..., req.body)
            if "Object.assign(" in line and "req.body" in line:
                findings.append(
                    VulnerabilityFinding(
                        vuln_type=VULN_MASS_ASSIGNMENT,
                        vuln_lines=[idx],
                        neutral_lines=[max(1, idx - 1), min(len(lines), idx + 1)],
                        description="Mass assignment vulnerability via direct Object.assign() from request body",
                        recommendation="Explicitly destructure allowed fields from req.body",
                        detected_symbol="Object.assign",
                    )
                )

        return findings

    @classmethod
    def select_optimal_fix(
        cls,
        candidate_fixes: List[str],
        vuln_type: str = VULN_SQLI,
    ) -> Tuple[int, str, float]:
        """Score candidate defensive patches and return the best fix index with explanation.
        
        Returns:
            (best_fix_index, explanation, confidence_score)
        """
        if not candidate_fixes:
            return (0, "No candidate fixes provided", 0.0)

        best_idx = 0
        best_score = -100.0
        best_reason = "Default selection"

        for idx, fix in enumerate(candidate_fixes):
            score = 0.0
            reasons: List[str] = []

            # 1. Parameterized Queries / Prepared Statements (Highest Defensive Standard)
            if any(k in fix for k in ("replacements:", "bind:", "replacements :", "bind :", "$1", "$2", ":param")):
                score += 50.0
                reasons.append("Employs parameterized query bindings (replacements/bind)")
            elif "prepared" in fix.lower() or "prepare(" in fix:
                score += 40.0
                reasons.append("Uses prepared statements")

            # 2. Modern Password Hashing & Cryptography
            if any(k in fix for k in ("bcrypt", "argon2", "pbkdf2", "scrypt")):
                score += 45.0
                reasons.append("Applies modern secure cryptographic hashing (bcrypt/argon2)")
            elif "sha256" in fix.lower() or "sha512" in fix.lower():
                score += 25.0
                reasons.append("Uses SHA-256/512")

            # 3. Defensive Validation & Allowlisting
            if any(k in fix for k in ("includes(", "indexOf(", "allowList", "whitelist", "validator.", "isAlpha")):
                score += 35.0
                reasons.append("Enforces strict input allowlisting/validation")

            # 4. Access Control & Authorization Checks
            if any(k in fix for k in ("req.user.id", "userId ===", "session.userId", "auth.userId")):
                score += 35.0
                reasons.append("Enforces user identity/ownership verification check")

            # 5. Safe Serialization / Escaping
            if any(k in fix for k in ("JSON.parse", "escapeHtml", "sanitizeHtml", "path.basename")):
                score += 30.0
                reasons.append("Applies sanitization or path normalization")

            # ── Penalize Anti-Patterns & Incomplete Fixes ──
            if "eval(" in fix or "exec(" in fix or "Function(" in fix:
                score -= 100.0
                reasons.append("Critical anti-pattern: Introduces or retains arbitrary code execution (eval/exec)")

            if bool(re.search(r"(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)[^;\"]*\$\{", fix, re.I)) or " + req." in fix:
                score -= 60.0
                reasons.append("Anti-pattern: Still interpolates raw request parameters into SQL/command")

            if "md5" in fix.lower() or "sha1" in fix.lower():
                score -= 40.0
                reasons.append("Anti-pattern: Retains insecure weak hashing algorithm")

            if "replace('" in fix or 'replace("' in fix:
                # Naive character blacklisting is easily bypassed
                score -= 15.0
                reasons.append("Anti-pattern: Relies on naive string replacement instead of parameterization")

            if score > best_score:
                best_score = score
                best_idx = idx
                best_reason = "; ".join(reasons) if reasons else "Highest heuristic evaluation score"

        confidence = min(0.99, max(0.5, 0.5 + (best_score / 100.0)))
        return (best_idx, best_reason, confidence)
