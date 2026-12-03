"""P64: AST-Based Dynamic Remediation Engine Tests.

Verifies:
1. Python AST parser detects SQLi in f-strings and string formatting.
2. Python AST parser detects shell=True command injection and pickle deserialization.
3. JavaScript scanner identifies SQL injection in raw sequelize/db queries.
4. JavaScript scanner detects path traversal in file delivery APIs.
5. Heuristic patch evaluator selects prepared statements over naive string escaping.
6. RemediationAnalyzer fallback dynamically localizes vulnerable lines on uncataloged targets.
"""
import pytest

from app.nexus.ast_remediation import (
    DynamicAstRemediation,
    VULN_COMMAND_INJECTION,
    VULN_DESERIALIZATION,
    VULN_PATH_TRAVERSAL,
    VULN_SQLI,
    VULN_WEAK_CRYPTO,
)
from app.nexus.remediation_engine import RemediationAnalyzer


def test_python_ast_sqli_detection():
    """Verify Python AST parser locates f-string and concatenation SQL injection."""
    py_code = """
import sqlite3

def get_user_profile(user_id):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # Line 8 is vulnerable
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
    return cursor.fetchone()
"""
    findings = DynamicAstRemediation.analyze_source_code(py_code, filename="views.py")
    assert len(findings) == 1
    assert findings[0].vuln_type == VULN_SQLI
    assert 8 in findings[0].vuln_lines


def test_python_ast_command_injection_and_pickle():
    """Verify Python AST parser locates shell=True and pickle.loads."""
    py_code = """
import os
import subprocess
import pickle

def run_backup(cmd, raw_bytes):
    # Line 8: Command Injection
    subprocess.Popen(cmd, shell=True)
    # Line 10: Insecure Deserialization
    data = pickle.loads(raw_bytes)
    return data
"""
    findings = DynamicAstRemediation.analyze_source_code(py_code, filename="tasks.py")
    assert len(findings) == 2
    types = [f.vuln_type for f in findings]
    assert VULN_COMMAND_INJECTION in types
    assert VULN_DESERIALIZATION in types


def test_javascript_sqli_detection():
    """Verify JavaScript scanner detects raw SQL interpolation in sequelize.query."""
    js_code = """
const models = require('../models')

module.exports = function searchProducts () {
  return (req, res, next) => {
    const criteria = req.query.q === 'undefined' ? '' : req.query.q ?? ''
    models.sequelize.query(`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`)
      .then(([products]) => {
        res.json(products)
      })
  }
}
"""
    findings = DynamicAstRemediation.analyze_source_code(js_code, filename="search.js")
    assert len(findings) >= 1
    sqli = [f for f in findings if f.vuln_type == VULN_SQLI][0]
    assert any(line in sqli.vuln_lines for line in (7, 8))


def test_javascript_path_traversal_detection():
    """Verify JavaScript scanner identifies unsanitized sendFile path traversal."""
    js_code = """
const path = require('path')

module.exports = function serveFile () {
  return (req, res) => {
    const file = req.params.file
    res.sendFile(path.resolve('ftp', file))
  }
}
"""
    findings = DynamicAstRemediation.analyze_source_code(js_code, filename="fileServer.js")
    assert any(f.vuln_type == VULN_PATH_TRAVERSAL for f in findings)


def test_heuristic_patch_selection():
    """Verify heuristic patch selector prefers parameterized queries over naive fixes."""
    candidate_fixes = [
        # Fix 0: Incomplete naive blacklist
        "models.sequelize.query(`SELECT * FROM Products WHERE name = '${criteria.replace(\"'\", \"\")}'`)",
        # Fix 1: Parameterized replacements (Defensive Standard)
        "models.sequelize.query('SELECT * FROM Products WHERE name = :criteria', { replacements: { criteria: criteria } })",
        # Fix 2: Still vulnerable string concatenation
        "models.sequelize.query('SELECT * FROM Products WHERE name = ' + criteria)",
    ]

    best_idx, reason, confidence = DynamicAstRemediation.select_optimal_fix(
        candidate_fixes, vuln_type=VULN_SQLI
    )

    assert best_idx == 1
    assert "replacements/bind" in reason
    assert confidence >= 0.7


def test_remediation_analyzer_dynamic_fallback():
    """Verify RemediationAnalyzer uses DynamicAstRemediation on uncataloged targets."""
    unknown_snippet = """
function queryDatabase(userInput) {
  return db.query(`SELECT * FROM Accounts WHERE id = ${userInput}`)
}
"""
    # For an unknown challenge key, RemediationAnalyzer dynamically analyzes the snippet
    vuln_lines = RemediationAnalyzer.get_vulnerable_lines("unknownCustomChallenge", snippet=unknown_snippet)
    assert 3 in vuln_lines

    candidate_fixes = [
        "return db.query(`SELECT * FROM Accounts WHERE id = ${userInput}`)",
        "return db.query('SELECT * FROM Accounts WHERE id = ?', { bind: [userInput] })",
    ]
    best_idx, rationale = RemediationAnalyzer.select_best_fix("unknownCustomChallenge", fixes=candidate_fixes)
    assert best_idx == 1
    assert "parameterized" in rationale.lower() or "replacements" in rationale.lower()
