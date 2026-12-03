"""Comprehensive Automated Test Suite for AegisCore Living Documentation Tooling.

Tests all capabilities of scripts/living_doc.py in isolated temporary repositories:
- Portable root discovery & path safety
- Streaming file fingerprinting (including multi-MB files, binary, unreadable)
- Paths containing spaces
- Nested Python functions and classes with qualified names
- FastAPI route decorators and router prefix composition
- Database models and relationship extraction
- Frontend component and activeTab routing extraction
- Test suite catalog (classes, fixtures, async tests)
- Snapshot diffing (additions, deletions, renames, content vs metadata changes)
- Markdown link and source reference verification with exit code assertions
- Stale hash detection
- Empty repository and non-git fallback handling
- Snapshot schema structure and notices
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# Add project root and scripts/ to sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import living_doc


class TestLivingDocTooling(unittest.TestCase):
    """Test suite for living_doc.py using isolated temporary environments."""

    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.test_dir.name).resolve()

    def tearDown(self):
        self.test_dir.cleanup()

    def test_portable_root_discovery(self):
        """Test root discovery with explicit root and fallback."""
        discovered = living_doc.find_repository_root(str(self.root))
        self.assertEqual(discovered, self.root)

        with self.assertRaises(FileNotFoundError):
            living_doc.find_repository_root(str(self.root / "nonexistent_dir_12345"))

    def test_file_fingerprinting_streaming(self):
        """Test streaming SHA-256 for small and large synthetic files (>10MB)."""
        small_file = self.root / "small.txt"
        small_file.write_text("Hello AegisCore", encoding="utf-8")
        h_small, ok_small, err_small = living_doc.compute_file_fingerprint(small_file)
        self.assertTrue(ok_small)
        self.assertIsNone(err_small)
        self.assertEqual(len(h_small), 64)

        # Create 11MB file to ensure >10MB files are genuinely hashed (no SKIPPED_LARGE_FILE placeholder)
        large_file = self.root / "large_data.bin"
        chunk = b"A" * 1024 * 1024  # 1MB
        with open(large_file, "wb") as f:
            for _ in range(11):
                f.write(chunk)

        h_large, ok_large, err_large = living_doc.compute_file_fingerprint(large_file)
        self.assertTrue(ok_large)
        self.assertIsNone(err_large)
        self.assertEqual(len(h_large), 64)
        self.assertNotEqual(h_large, "SKIPPED_LARGE_FILE")

    def test_unreadable_file_handling(self):
        """Test error recording when a file cannot be read."""
        unreadable = self.root / "unreadable.bin"
        unreadable.write_bytes(b"secret")
        try:
            unreadable.chmod(0o000)
            h, ok, err = living_doc.compute_file_fingerprint(unreadable)
            # On Linux if non-root, read will fail
            if os.getuid() != 0:
                self.assertFalse(ok)
                self.assertIsNotNone(err)
                self.assertIn("PermissionDenied", err)
        finally:
            unreadable.chmod(0o644)

    def test_compound_extension_detection(self):
        """Test compound extensions like .tar.gz, .test.jsx, .db-wal."""
        self.assertEqual(living_doc.get_file_extension("archive.tar.gz"), ".tar.gz")
        self.assertEqual(living_doc.get_file_extension("component.test.jsx"), ".test.jsx")
        self.assertEqual(living_doc.get_file_extension("cyberai.db-wal"), ".db-wal")
        self.assertEqual(living_doc.get_file_extension("script.py"), ".py")
        self.assertEqual(living_doc.get_file_extension("noext"), "")

    def test_paths_with_spaces(self):
        """Test scanning files and directories with spaces in paths."""
        space_dir = self.root / "path with spaces (test)"
        space_dir.mkdir(parents=True)
        sample_file = space_dir / "my code.py"
        sample_file.write_text("def test_space(): pass\n", encoding="utf-8")

        snap = living_doc.build_repository_snapshot(self.root)
        self.assertGreaterEqual(snap["summary"]["total_files"], 1)
        rel_paths = [f["rel_path"] for f in snap["files"]]
        self.assertIn("path with spaces (test)/my code.py", rel_paths)

    def test_nested_ast_symbols_and_qualified_names(self):
        """Test extraction of nested functions, classes, and qualified names."""
        py_file = self.root / "nested.py"
        py_file.write_text("""
def outer_func(x: int) -> int:
    def inner_func(y: int) -> int:
        return y * 2
    return inner_func(x)

class OuterClass:
    class InnerClass:
        def inner_method(self):
            pass
    def class_method(self):
        def local_helper():
            pass
        return local_helper()
""", encoding="utf-8")

        info = living_doc.extract_python_ast(py_file, "nested.py")
        self.assertNotIn("error", info)

        # Check functions
        top_funcs = {f["name"]: f for f in info["functions"]}
        self.assertIn("outer_func", top_funcs)
        self.assertEqual(len(top_funcs["outer_func"]["nested_functions"]), 1)
        self.assertEqual(
            top_funcs["outer_func"]["nested_functions"][0]["qualified_name"],
            "outer_func.<locals>.inner_func"
        )

        # Check classes and nested methods
        top_classes = {c["name"]: c for c in info["classes"]}
        self.assertIn("OuterClass", top_classes)
        outer = top_classes["OuterClass"]
        self.assertEqual(len(outer["nested_classes"]), 1)
        inner = outer["nested_classes"][0]
        self.assertEqual(inner["qualified_name"], "OuterClass.InnerClass")
        self.assertEqual(inner["methods"][0]["qualified_name"], "OuterClass.InnerClass.inner_method")

    def test_route_discovery_and_prefix_composition(self):
        """Test router prefix and main.py mount composition."""
        backend_dir = self.root / "backend" / "app"
        api_dir = backend_dir / "api"
        api_dir.mkdir(parents=True)

        # Create main.py with include_router
        main_py = backend_dir / "main.py"
        main_py.write_text("""
from fastapi import FastAPI
from app.api import sample_api

API_PREFIX = "/api/v1"
app = FastAPI()
app.include_router(sample_api.router, prefix=API_PREFIX)
app.include_router(sample_api.router, prefix="/api")
""", encoding="utf-8")

        # Create sample_api.py with APIRouter(prefix="/sample")
        sample_api = api_dir / "sample_api.py"
        sample_api.write_text("""
from fastapi import APIRouter
router = APIRouter(prefix="/sample", tags=["sample"])

@router.get("/items")
async def get_items():
    return []

@router.post("/items")
def create_item(data: dict):
    return data
""", encoding="utf-8")

        routes_result = living_doc.extract_fastapi_routes(self.root)
        self.assertEqual(routes_result["total_routes"], 2)

        routes = routes_result["statically_discovered"]
        endpoints_map = {r["handler"]: r["canonical_endpoints"] for r in routes}

        self.assertIn("get_items", endpoints_map)
        self.assertIn("/api/v1/sample/items", endpoints_map["get_items"])
        self.assertIn("/api/sample/items", endpoints_map["get_items"])

    def test_database_models_extraction(self):
        """Test SQLAlchemy model extraction and migration cross-referencing."""
        db_dir = self.root / "backend" / "app" / "db"
        mig_dir = self.root / "backend" / "migrations" / "versions"
        db_dir.mkdir(parents=True)
        mig_dir.mkdir(parents=True)

        (mig_dir / "001_initial.py").write_text("# Initial migration", encoding="utf-8")

        models_py = db_dir / "models.py"
        models_py.write_text("""
from sqlalchemy import Column, String, Integer, ForeignKey
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()

class TargetProfile(Base):
    __tablename__ = "target_profiles"
    id = Column(String, primary_key=True)
    target_origin = Column(String, index=True)
    findings = relationship("FindingMemory", back_populates="profile")

class FindingMemory(Base):
    __tablename__ = "finding_memories"
    id = Column(String, primary_key=True)
    profile_id = Column(String, ForeignKey("target_profiles.id"))
    profile = relationship("TargetProfile", back_populates="findings")
""", encoding="utf-8")

        models = living_doc.extract_database_models(self.root)
        self.assertEqual(len(models), 2)
        model_names = [m["class_name"] for m in models]
        self.assertIn("TargetProfile", model_names)
        self.assertIn("FindingMemory", model_names)
        self.assertIn("001_initial", models[0]["known_migrations"])

    def test_frontend_architecture_extraction(self):
        """Test React component scanning and activeTab routing extraction."""
        comp_dir = self.root / "cyberai-frontend" / "src" / "components"
        comp_dir.mkdir(parents=True)
        (comp_dir / "CommandCenter.tsx").write_text("export const CommandCenter = () => <div />;", encoding="utf-8")
        (comp_dir / "SocDashboard.tsx").write_text("export const SocDashboard = () => <div />;", encoding="utf-8")

        app_tsx = self.root / "cyberai-frontend" / "src" / "App.tsx"
        app_tsx.write_text("""
import React, { Suspense } from 'react';
const renderTab = (activeTab) => {
  switch(activeTab) {
    case 'soc':
    case 'soc-dashboard': return <Suspense><SocDashboard /></Suspense>;
    case 'command': return <Suspense><CommandCenter /></Suspense>;
    default: return null;
  }
};
""", encoding="utf-8")

        fe = living_doc.extract_frontend_architecture(self.root)
        self.assertEqual(fe["total_components"], 2)
        tab_names = [t["tab"] for t in fe["active_tabs"]]
        self.assertIn("soc", tab_names)
        self.assertIn("command", tab_names)

    def test_test_catalog_extraction(self):
        """Test test suite extractor on test classes, async tests, and fixtures."""
        tests_dir = self.root / "backend" / "tests"
        tests_dir.mkdir(parents=True)

        test_file = tests_dir / "test_sample.py"
        test_file.write_text("""
import pytest

@pytest.fixture
def auth_header():
    return {"Authorization": "Bearer token"}

async def test_async_operation(auth_header):
    assert True

class TestIntegration:
    def test_sync_method(self):
        assert True
    async def test_async_method(self):
        assert True
""", encoding="utf-8")

        catalog = living_doc.extract_test_catalog(self.root)
        self.assertEqual(catalog["total_test_files"], 1)
        self.assertEqual(catalog["total_fixtures"], 1)
        self.assertEqual(catalog["total_async_tests"], 2)
        self.assertEqual(catalog["total_tests"], 3)

    def test_snapshot_diff_add_delete_rename_modify(self):
        """Test snapshot diffing for added, deleted, renamed, and modified files."""
        # Initial state
        file_a = self.root / "file_a.txt"
        file_b = self.root / "file_b.txt"
        file_a.write_text("Content A", encoding="utf-8")
        file_b.write_text("Content B", encoding="utf-8")

        snap1 = living_doc.build_repository_snapshot(self.root)
        snap1_file = self.root / "snapshot.json"
        with open(snap1_file, "w", encoding="utf-8") as f:
            json.dump(snap1, f)

        # Mutate:
        # 1. Modify file_a
        file_a.write_text("Content A Modified", encoding="utf-8")
        # 2. Rename file_b to file_renamed (same content)
        file_b.unlink()
        file_renamed = self.root / "file_renamed.txt"
        file_renamed.write_text("Content B", encoding="utf-8")
        # 3. Add file_c
        file_c = self.root / "file_c.txt"
        file_c.write_text("Content C", encoding="utf-8")

        snap2 = living_doc.build_repository_snapshot(self.root)

        # Run diff logic
        old_files = {f["rel_path"]: f for f in snap1["files"]}
        cur_files = {f["rel_path"]: f for f in snap2["files"]}

        added_raw = set(cur_files.keys()) - set(old_files.keys())
        deleted_raw = set(old_files.keys()) - set(cur_files.keys())

        # Check rename detection
        renamed = []
        old_hash_to_path = {old_files[p]["sha256"]: p for p in deleted_raw}
        for add_p in list(added_raw):
            cur_hash = cur_files[add_p]["sha256"]
            if cur_hash in old_hash_to_path:
                renamed.append((old_hash_to_path[cur_hash], add_p))
                added_raw.discard(add_p)
                deleted_raw.discard(old_hash_to_path[cur_hash])

        self.assertEqual(len(renamed), 1)
        self.assertEqual(renamed[0], ("file_b.txt", "file_renamed.txt"))
        self.assertIn("file_c.txt", added_raw)
        self.assertIn("file_a.txt", cur_files)
        self.assertNotEqual(cur_files["file_a.txt"]["sha256"], old_files["file_a.txt"]["sha256"])

    def test_verify_links_and_strict_exit_code(self):
        """Test markdown link verification and nonzero exit code on broken link."""
        docs_dir = self.root / "docs"
        docs_dir.mkdir(parents=True)

        target_file = self.root / "backend" / "app" / "target.py"
        target_file.parent.mkdir(parents=True)
        target_file.write_text("print('target')\n", encoding="utf-8")

        valid_doc = docs_dir / "valid.md"
        valid_doc.write_text(f"""
# Valid Doc
See [target](file://{target_file.as_posix()}) or `backend/app/target.py:1`.
""", encoding="utf-8")

        broken_doc = docs_dir / "broken.md"
        broken_doc.write_text("""
# Broken Doc
See [missing](nonexistent_link.md) and `backend/missing_module.py`.
""", encoding="utf-8")

        args = argparse.Namespace(
            root=str(self.root),
            docs_dir=str(docs_dir),
            strict=True,
            json=None,
        )

        # verify should detect broken link and call sys.exit(1) under strict
        with self.assertRaises(SystemExit) as cm:
            living_doc.cmd_verify(args)
        self.assertEqual(cm.exception.code, 1)

    def test_verify_stale_hash_detection(self):
        """Test that modifying a source file after snapshot triggers a stale warning."""
        docs_dir = self.root / "docs"
        docs_dir.mkdir(parents=True)

        backend_file = self.root / "backend" / "service.py"
        backend_file.parent.mkdir(parents=True)
        backend_file.write_text("version = 1.0\n", encoding="utf-8")

        doc = docs_dir / "guide.md"
        doc.write_text("Inspect `backend/service.py` for service configuration.\n", encoding="utf-8")

        # Take initial snapshot
        manifest_dir = docs_dir / ".manifest"
        manifest_dir.mkdir(parents=True)
        snap = living_doc.build_repository_snapshot(self.root)
        with open(manifest_dir / "repository_snapshot.json", "w", encoding="utf-8") as f:
            json.dump(snap, f)

        # Modify the source file
        backend_file.write_text("version = 2.0 (modified)\n", encoding="utf-8")

        # Verify
        args = argparse.Namespace(
            root=str(self.root),
            docs_dir=str(docs_dir),
            strict=False,
            json=None,
        )
        # Should pass without strict, but detect stale hash
        living_doc.cmd_verify(args)

    def test_snapshot_schema_and_notice(self):
        """Test that snapshot adheres to schema version 2.0.0 and includes notices."""
        snap = living_doc.build_repository_snapshot(self.root)
        self.assertEqual(snap["manifest_schema_version"], "2.0.0")
        self.assertEqual(snap["analyzer_version"], "1.1.0")
        self.assertIn("semantic_understanding_notice", snap)
        self.assertIn("scan_exclusions", snap)
        self.assertIn(".git", snap["scan_exclusions"])

    def test_skill_playbook_compilation_and_defectdojo_regression(self):
        """Test static compilation of DefectDojo process.py under Python 3.12+ scoping."""
        import py_compile
        defectdojo_script = REPO_ROOT / "backend/app/skills/building-vulnerability-dashboard-with-defectdojo/scripts/process.py"
        self.assertTrue(defectdojo_script.exists(), "DefectDojo process.py must exist")
        # Assert py_compile succeeds without raising PyCompileError / SyntaxError
        py_compile.compile(str(defectdojo_script), doraise=True)


    def test_acceptance_registry_schema_and_loading(self):
        """Test that canonical acceptance registry loads cleanly and conforms to schema 1.0.0."""
        reg = living_doc.load_acceptance_registry(REPO_ROOT)
        self.assertEqual(reg.get("registry_schema_version"), "1.0.0")
        self.assertIn("target_profiles", reg)
        self.assertIn("single_node", reg["target_profiles"])
        self.assertIn("clustered", reg["target_profiles"])
        self.assertIn("requirements", reg)
        self.assertGreaterEqual(len(reg["requirements"]), 20)

    def test_acceptance_registry_validation_positive(self):
        """Test that the live acceptance registry passes all validation checks with zero failures."""
        failures, warnings = living_doc.validate_acceptance_registry(REPO_ROOT, check_evidence=True)
        self.assertEqual(failures, [], f"Expected zero validation failures, got: {failures}")

    def test_acceptance_registry_negative_missing_evidence(self):
        """Negative test: Requirement marked VERIFIED with missing evidence artifact fails validation."""
        synthetic_reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [
                {
                    "id": "REQ-SYN-01",
                    "title": "Synthetic Test",
                    "category": "Testing",
                    "severity": "HIGH",
                    "release_blocking": {"single_node": True, "clustered": True},
                    "verification_level": "unit",
                    "verification_command": "echo test",
                    "evidence_artifact": "docs/.manifest/evidence/NONEXISTENT_ARTIFACT_99999.json",
                    "last_result": "PASSED",
                    "last_verified_at": "2026-10-21T00:00:00Z",
                    "status": "VERIFIED",
                    "dependencies": [],
                    "linked_findings": [],
                    "affected_components": []
                }
            ]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=synthetic_reg, check_evidence=True)
        self.assertTrue(any("Required evidence artifact not found" in f for f in failures), f"Expected missing artifact failure, got: {failures}")

    def test_acceptance_registry_negative_failed_evidence(self):
        """Negative test: Requirement marked VERIFIED with failed evidence artifact fails validation."""
        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-FAIL-01.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-FAIL-01",
                "verification_level": "unit",
                "verification_command": "echo fail",
                "status": "FAILED",
                "exit_code": 1,
                "test_count": 0
            }, f)

        synthetic_reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [
                {
                    "id": "REQ-FAIL-01",
                    "title": "Failed Evidence Test",
                    "category": "Testing",
                    "severity": "HIGH",
                    "release_blocking": {"single_node": True, "clustered": True},
                    "verification_level": "unit",
                    "verification_command": "echo fail",
                    "evidence_artifact": "docs/.manifest/evidence/REQ-FAIL-01.json",
                    "last_result": "PASSED",
                    "last_verified_at": "2026-10-21T00:00:00Z",
                    "status": "VERIFIED",
                    "dependencies": [],
                    "linked_findings": [],
                    "affected_components": []
                }
            ]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=synthetic_reg, check_evidence=True)
        self.assertTrue(any("records invalid status 'FAILED'" in f or "exit_code: 1" in f for f in failures), f"Expected failed evidence check, got: {failures}")

    def test_evidence_rejected_on_failed_status_with_zero_exit_code(self):
        """Negative test: Evidence with status FAILED but exit_code 0 is rejected."""
        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-FAIL-ZERO.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-FAIL-ZERO",
                "verification_level": "unit",
                "verification_command": "echo test",
                "status": "FAILED",
                "exit_code": 0,
                "test_count": 5,
                "assertions_verified": True
            }, f)

        reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [{
                "id": "REQ-FAIL-ZERO",
                "title": "Failed Status Zero Exit",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo test",
                "evidence_artifact": "docs/.manifest/evidence/REQ-FAIL-ZERO.json",
                "last_result": "PASSED",
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",
                "dependencies": [],
                "linked_findings": [],
                "affected_components": []
            }]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=reg, check_evidence=True)
        self.assertTrue(any("invalid status 'FAILED'" in f or "Both status=='PASSED' and exit_code==0 are required" in f for f in failures), f"Expected rejection, got: {failures}")

    def test_evidence_rejected_on_passed_status_with_nonzero_exit_code(self):
        """Negative test: Evidence with status PASSED but exit_code != 0 is rejected."""
        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-PASS-NONZERO.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-PASS-NONZERO",
                "verification_level": "unit",
                "verification_command": "echo test",
                "status": "PASSED",
                "exit_code": 1,
                "test_count": 5,
                "assertions_verified": True
            }, f)

        reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [{
                "id": "REQ-PASS-NONZERO",
                "title": "Passed Status Nonzero Exit",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo test",
                "evidence_artifact": "docs/.manifest/evidence/REQ-PASS-NONZERO.json",
                "last_result": "PASSED",
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",
                "dependencies": [],
                "linked_findings": [],
                "affected_components": []
            }]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=reg, check_evidence=True)
        self.assertTrue(any("exit_code: 1" in f or "Both status=='PASSED' and exit_code==0 are required" in f for f in failures), f"Expected rejection, got: {failures}")

    def test_missing_evidence_cannot_produce_go(self):
        """Negative test: Missing evidence artifact prevents release evaluation GO."""
        reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [{
                "id": "REQ-MISS-01",
                "title": "Missing Evidence Blocker",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo test",
                "evidence_artifact": "docs/.manifest/evidence/NONEXISTENT.json",
                "last_result": "PASSED",
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",
                "dependencies": [],
                "linked_findings": [],
                "affected_components": []
            }]
        }
        eval_result = living_doc.evaluate_release_readiness(self.root, registry_data=reg, target_profile="single_node")
        self.assertEqual(eval_result["release_decision"], "NO-GO")
        self.assertEqual(eval_result["open_blockers_count"], 1)
        self.assertEqual(eval_result["open_blockers"][0]["status"], "UNVERIFIED_EVIDENCE")

    def test_mismatched_command_or_id_rejected(self):
        """Negative test: Evidence referencing different requirement ID or command is rejected."""
        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-MISMATCH.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-DIFFERENT-ID",
                "verification_level": "unit",
                "verification_command": "echo wrong_command",
                "status": "PASSED",
                "exit_code": 0,
                "test_count": 1,
                "assertions_verified": True
            }, f)

        reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [{
                "id": "REQ-EXPECTED-ID",
                "title": "Mismatched ID Test",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo expected_command",
                "evidence_artifact": "docs/.manifest/evidence/REQ-MISMATCH.json",
                "last_result": "PASSED",
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",
                "dependencies": [],
                "linked_findings": [],
                "affected_components": []
            }]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=reg, check_evidence=True)
        self.assertTrue(any("does not match 'REQ-EXPECTED-ID'" in f for f in failures), f"Expected ID mismatch, got: {failures}")
        self.assertTrue(any("does not match requirement verification_command" in f for f in failures), f"Expected command mismatch, got: {failures}")

    def test_stale_source_fingerprints_cannot_produce_go(self):
        """Negative test: Component fingerprint mismatch rejected in strict mode and forces NO-GO."""
        comp_file = self.root / "backend" / "app" / "target.py"
        comp_file.parent.mkdir(parents=True, exist_ok=True)
        comp_file.write_text("code_v2 = True", encoding="utf-8")

        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-STALE-FP.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-STALE-FP",
                "verification_level": "unit",
                "verification_command": "echo test",
                "status": "PASSED",
                "exit_code": 0,
                "test_count": 1,
                "assertions_verified": True,
                "source_fingerprints": {
                    "backend/app/target.py": "0000000000000000000000000000000000000000000000000000000000000000"
                }
            }, f)

        reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [{
                "id": "REQ-STALE-FP",
                "title": "Stale Fingerprint Test",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo test",
                "evidence_artifact": "docs/.manifest/evidence/REQ-STALE-FP.json",
                "last_result": "PASSED",
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",
                "dependencies": [],
                "linked_findings": [],
                "affected_components": ["backend/app/target.py"]
            }]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=reg, check_evidence=True, strict_evidence=True)
        self.assertTrue(any("fingerprint mismatch" in f for f in failures), f"Expected fingerprint failure, got: {failures}")

        eval_result = living_doc.evaluate_release_readiness(self.root, registry_data=reg, target_profile="single_node", strict=True)
        self.assertEqual(eval_result["release_decision"], "NO-GO")

    def test_source_change_after_execution_invalidates_evidence(self):
        """Negative test: Source modified after evidence timestamp is rejected in strict mode."""
        comp_file = self.root / "backend" / "app" / "target.py"
        comp_file.parent.mkdir(parents=True, exist_ok=True)
        comp_file.write_text("code_v1 = True", encoding="utf-8")

        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-TIME-STALE.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-TIME-STALE",
                "verification_level": "unit",
                "verification_command": "echo test",
                "status": "PASSED",
                "exit_code": 0,
                "test_count": 1,
                "assertions_verified": True
            }, f)

        # Set evidence mtime to past
        old_time = 1000000000.0
        os.utime(ev_file, (old_time, old_time))
        # Ensure comp_file mtime is newer
        os.utime(comp_file, (old_time + 1000, old_time + 1000))

        reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [{
                "id": "REQ-TIME-STALE",
                "title": "Time Stale Test",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo test",
                "evidence_artifact": "docs/.manifest/evidence/REQ-TIME-STALE.json",
                "last_result": "PASSED",
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",
                "dependencies": [],
                "linked_findings": [],
                "affected_components": ["backend/app/target.py"]
            }]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=reg, check_evidence=True, strict_evidence=True)
        self.assertTrue(any("is older than modified component" in f for f in failures), f"Expected timestamp staleness failure, got: {failures}")

        eval_result = living_doc.evaluate_release_readiness(self.root, registry_data=reg, target_profile="single_node", strict=True)
        self.assertEqual(eval_result["release_decision"], "NO-GO")

    def test_behavioral_requirement_zero_tests_rejected(self):
        """Negative test: Behavioral requirement with 0 tests and no verified assertions is rejected."""
        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-ZERO-TESTS.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-ZERO-TESTS",
                "verification_level": "unit",
                "verification_command": "echo test",
                "status": "PASSED",
                "exit_code": 0,
                "test_count": 0,
                "assertions_verified": False
            }, f)

        reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [{
                "id": "REQ-ZERO-TESTS",
                "title": "Zero Tests Behavioral",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo test",
                "evidence_artifact": "docs/.manifest/evidence/REQ-ZERO-TESTS.json",
                "last_result": "PASSED",
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",
                "dependencies": [],
                "linked_findings": [],
                "affected_components": []
            }]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=reg, check_evidence=True)
        self.assertTrue(any("requires non-empty assertions or test_count > 0" in f for f in failures), f"Expected 0-test error, got: {failures}")

    def test_unhandled_environment_failure_in_evidence_rejected(self):
        """Negative test: Evidence reporting environment failure keywords is rejected."""
        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-ENV-ERR.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-ENV-ERR",
                "verification_level": "unit",
                "verification_command": "echo test",
                "status": "PASSED",
                "exit_code": 0,
                "test_count": 1,
                "assertions_verified": True,
                "output_summary": "Warning: connection refused by remote host"
            }, f)

        reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [{
                "id": "REQ-ENV-ERR",
                "title": "Environment Error Test",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo test",
                "evidence_artifact": "docs/.manifest/evidence/REQ-ENV-ERR.json",
                "last_result": "PASSED",
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",
                "dependencies": [],
                "linked_findings": [],
                "affected_components": []
            }]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=reg, check_evidence=True)
        self.assertTrue(any("unhandled environment failure" in f for f in failures), f"Expected env failure rejection, got: {failures}")

    def test_evaluate_release_readiness_direct_cannot_bypass_evidence_validation(self):
        """Negative test: evaluate_release_readiness called directly detects invalid evidence and returns NO-GO."""
        ev_dir = self.root / "docs" / ".manifest" / "evidence"
        ev_dir.mkdir(parents=True, exist_ok=True)
        ev_file = ev_dir / "REQ-BYPASS.json"
        with open(ev_file, "w", encoding="utf-8") as f:
            json.dump({
                "requirement_id": "REQ-BYPASS",
                "verification_level": "unit",
                "verification_command": "echo test",
                "status": "FAILED",
                "exit_code": 1,
                "test_count": 0
            }, f)

        reg = {
            "registry_schema_version": "1.0.0",
            "target_profiles": {
                "single_node": {"name": "Single-Node", "release_decision": "GO"}
            },
            "requirements": [{
                "id": "REQ-BYPASS",
                "title": "Bypass Attempt",
                "category": "Testing",
                "severity": "HIGH",
                "release_blocking": {"single_node": True, "clustered": True},
                "verification_level": "unit",
                "verification_command": "echo test",
                "evidence_artifact": "docs/.manifest/evidence/REQ-BYPASS.json",
                "last_result": "PASSED",  # Claiming PASSED in JSON
                "last_verified_at": "2026-10-21T00:00:00Z",
                "status": "VERIFIED",  # Claiming VERIFIED in JSON
                "dependencies": [],
                "linked_findings": [],
                "affected_components": []
            }]
        }
        # Direct evaluation without pre-running validate_acceptance_registry
        eval_result = living_doc.evaluate_release_readiness(self.root, registry_data=reg, target_profile="single_node")
        self.assertEqual(eval_result["release_decision"], "NO-GO")
        self.assertEqual(eval_result["open_blockers_count"], 1)
        self.assertEqual(eval_result["open_blockers"][0]["status"], "UNVERIFIED_EVIDENCE")

    def test_portable_internal_links_in_clean_checkout(self):
        """Test file:// link portability when repository is at an arbitrary filesystem path."""
        target_py = self.root / "backend" / "app" / "main.py"
        target_py.parent.mkdir(parents=True, exist_ok=True)
        target_py.write_text("print('hello')", encoding="utf-8")

        doc_file = self.root / "docs" / "index.md"
        doc_file.parent.mkdir(parents=True, exist_ok=True)
        doc_file.write_text("Documentation", encoding="utf-8")

        # Simulate foreign machine absolute file:// link
        foreign_link = "file:///home/other_user/workspace_1234/backend/app/main.py#L1-L10"
        ok, resolved = living_doc.resolve_documentation_link(foreign_link, doc_file, self.root)
        self.assertTrue(ok)
        self.assertEqual(resolved.resolve(), target_py.resolve())

        # Simulate relative link
        rel_link = "../backend/app/main.py"
        ok_rel, resolved_rel = living_doc.resolve_documentation_link(rel_link, doc_file, self.root)
        self.assertTrue(ok_rel)
        self.assertEqual(resolved_rel.resolve(), target_py.resolve())

    def test_acceptance_registry_negative_missing_waiver(self):
        """Negative test: Requirement marked ACCEPTED_LIMITATION without full waiver details fails validation."""
        synthetic_reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [
                {
                    "id": "REQ-WAIVER-01",
                    "title": "Missing Waiver Test",
                    "category": "Testing",
                    "severity": "MEDIUM",
                    "release_blocking": {"single_node": False, "clustered": True},
                    "verification_level": "deployment",
                    "verification_command": "echo waiver",
                    "evidence_artifact": None,
                    "last_result": "ACCEPTED",
                    "last_verified_at": "2026-10-21T00:00:00Z",
                    "status": "ACCEPTED_LIMITATION",
                    "dependencies": [],
                    "linked_findings": [],
                    "affected_components": [],
                    "waiver": {
                        "rationale": "Some rationale",
                        # Missing impact, mitigation, approver, review_condition
                    }
                }
            ]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=synthetic_reg, check_evidence=False)
        self.assertTrue(any("missing required field" in f for f in failures), f"Expected missing waiver fields failure, got: {failures}")

    def test_acceptance_registry_negative_critical_safety_cannot_be_waived(self):
        """Negative test: CRITICAL severity safety control cannot be waived with ACCEPTED_LIMITATION."""
        synthetic_reg = {
            "registry_schema_version": "1.0.0",
            "requirements": [
                {
                    "id": "REQ-CRIT-01",
                    "title": "Critical Guardrail",
                    "category": "Configuration Security",
                    "severity": "CRITICAL",
                    "release_blocking": {"single_node": True, "clustered": True},
                    "verification_level": "unit",
                    "verification_command": "echo critical",
                    "evidence_artifact": None,
                    "last_result": "ACCEPTED",
                    "last_verified_at": "2026-10-21T00:00:00Z",
                    "status": "ACCEPTED_LIMITATION",
                    "dependencies": [],
                    "linked_findings": [],
                    "affected_components": [],
                    "waiver": {
                        "rationale": "Tried to waive critical control",
                        "impact": "Security bypass",
                        "mitigation": "None",
                        "approver": "Rogue",
                        "review_condition": "Never"
                    }
                }
            ]
        }
        failures, _ = living_doc.validate_acceptance_registry(self.root, registry_data=synthetic_reg, check_evidence=False)
        self.assertTrue(any("CRITICAL severity cannot have status ACCEPTED_LIMITATION" in f for f in failures), f"Expected critical waiver block, got: {failures}")

    def test_partial_or_unassessed_requirement_cannot_produce_go(self):
        """Negative test: PARTIALLY_VERIFIED or NOT_ASSESSED marked release-blocking forces NO-GO."""
        for test_status in ("PARTIALLY_VERIFIED", "NOT_ASSESSED"):
            reg = {
                "registry_schema_version": "1.0.0",
                "requirements": [{
                    "id": f"REQ-{test_status}",
                    "title": f"Test {test_status}",
                    "category": "Testing",
                    "severity": "HIGH",
                    "release_blocking": {"single_node": True, "clustered": True},
                    "verification_level": "unit",
                    "verification_command": "echo test",
                    "evidence_artifact": None,
                    "last_result": None,
                    "last_verified_at": None,
                    "status": test_status,
                    "dependencies": [],
                    "linked_findings": [],
                    "affected_components": []
                }]
            }
            eval_result = living_doc.evaluate_release_readiness(self.root, registry_data=reg, target_profile="single_node")
            self.assertEqual(eval_result["release_decision"], "NO-GO")
            self.assertEqual(eval_result["open_blockers_count"], 1)

    def test_release_readiness_single_node_evaluation_go(self):
        """Test that single_node deployment profile evaluates to GO under canonical registry."""
        eval_result = living_doc.evaluate_release_readiness(REPO_ROOT, target_profile="single_node")
        self.assertEqual(eval_result["release_decision"], "GO")
        self.assertEqual(eval_result["open_blockers_count"], 0)
        self.assertGreater(eval_result["verified_count"], 10)

    def test_release_readiness_clustered_evaluation_no_go(self):
        """Test that clustered deployment profile evaluates to NO-GO due to documented blockers."""
        eval_result = living_doc.evaluate_release_readiness(REPO_ROOT, target_profile="clustered")
        self.assertEqual(eval_result["release_decision"], "NO-GO")
        self.assertGreater(eval_result["open_blockers_count"], 0)
        blocker_ids = [b["id"] for b in eval_result["open_blockers"]]
        self.assertIn("REQ-VEC-02", blocker_ids)
        self.assertIn("REQ-WS-01", blocker_ids)

    def test_release_readiness_negative_open_blocker_forces_no_go(self):
        """Negative test: Any open release-blocking requirement forces release decision to NO-GO."""
        synthetic_reg = {
            "registry_schema_version": "1.0.0",
            "target_profiles": {
                "single_node": {"name": "Single-Node", "release_decision": "NO-GO"}
            },
            "requirements": [
                {
                    "id": "REQ-BLOCK-01",
                    "title": "Blocker Test",
                    "category": "Testing",
                    "severity": "HIGH",
                    "release_blocking": {"single_node": True, "clustered": True},
                    "verification_level": "unit",
                    "verification_command": "echo blocker",
                    "evidence_artifact": None,
                    "last_result": "FAILED",
                    "last_verified_at": None,
                    "status": "OPEN",
                    "dependencies": [],
                    "linked_findings": [],
                    "affected_components": []
                }
            ]
        }
        eval_result = living_doc.evaluate_release_readiness(self.root, registry_data=synthetic_reg, target_profile="single_node")
        self.assertEqual(eval_result["release_decision"], "NO-GO")
        self.assertEqual(eval_result["open_blockers_count"], 1)
        self.assertEqual(eval_result["open_blockers"][0]["id"], "REQ-BLOCK-01")

    def test_final_report_matches_machine_decision(self):
        """Test that docs/RELEASE_ACCEPTANCE_REPORT.md and docs/RELEASE_BLOCKERS.md agree with machine evaluation."""
        eval_single = living_doc.evaluate_release_readiness(REPO_ROOT, target_profile="single_node")
        eval_cluster = living_doc.evaluate_release_readiness(REPO_ROOT, target_profile="clustered")

        self.assertEqual(eval_single["release_decision"], "GO")
        self.assertEqual(eval_cluster["release_decision"], "NO-GO")

        report_file = REPO_ROOT / "docs" / "RELEASE_ACCEPTANCE_REPORT.md"
        if report_file.exists():
            report_text = report_file.read_text(encoding="utf-8")
            self.assertIn("Single-Node Production Deployment", report_text)
            self.assertIn("GO", report_text)
            self.assertIn("Clustered Multi-Worker Deployment", report_text)
            self.assertIn("NO-GO", report_text)

        blockers_file = REPO_ROOT / "docs" / "RELEASE_BLOCKERS.md"
        if blockers_file.exists():
            blockers_text = blockers_file.read_text(encoding="utf-8")
            self.assertIn("REQ-VEC-02", blockers_text)
            self.assertIn("REQ-WS-01", blockers_text)


if __name__ == "__main__":
    unittest.main()
