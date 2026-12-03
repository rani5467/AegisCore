"""Tests for P59 — Advanced File Integrity, Upload & Document Security Engine."""
from __future__ import annotations

import json
import pytest

from app.nexus.file_integrity_engine import (
    FileIntegrityVulnerabilityType,
    FileIntegrityFinding,
    FileIntegrityProbe,
    FileIntegrityResult,
    verify_file_extension_whitelist,
    verify_file_size_limit,
    calculate_gdpr_vowel_collision,
    generate_mock_stl_asset,
    generate_diagnostic_multipart_body,
    generate_file_upload_probes,
    generate_static_asset_probes,
    generate_document_business_logic_probes,
    generate_all_file_integrity_probes,
    evaluate_file_integrity_result,
)
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    CATEGORY_TO_VALIDATOR_MAP,
    validation_result_facts,
)
from app.nexus.models import MissionState, MissionStep
from app.nexus.recon_scheduler import BugBountyScheduler


def test_file_extension_whitelist():
    """Verify defensive extension whitelisting."""
    assert verify_file_extension_whitelist("document.pdf") is True
    assert verify_file_extension_whitelist("data.xml") is True
    assert verify_file_extension_whitelist("archive.zip") is True
    assert verify_file_extension_whitelist("config.yml") is True
    assert verify_file_extension_whitelist("config.YAML") is True

    # Disallowed extensions
    assert verify_file_extension_whitelist("payload.exe") is False
    assert verify_file_extension_whitelist("script.py") is False
    assert verify_file_extension_whitelist("shell.sh") is False
    assert verify_file_extension_whitelist("noextension") is False


def test_file_size_limit():
    """Verify defensive upload byte size limits."""
    assert verify_file_size_limit(b"A" * 1000) is True
    assert verify_file_size_limit(b"A" * 100000) is True
    assert verify_file_size_limit(b"A" * 100001) is False
    assert verify_file_size_limit(b"A" * 200000) is False


def test_gdpr_vowel_collision():
    """Verify GDPR email vowel-masking collision detection."""
    # admin@juice-sh.op and edmin@juice-sh.op mask to *dm*n@j**c*-sh.*p
    assert calculate_gdpr_vowel_collision("admin@juice-sh.op", "edmin@juice-sh.op") is True
    assert calculate_gdpr_vowel_collision("admin@juice-sh.op", "odmin@juice-sh.op") is True
    assert calculate_gdpr_vowel_collision("user@domain.test", "ysir@domain.test") is False
    # Same email is not a cross-account collision
    assert calculate_gdpr_vowel_collision("admin@juice-sh.op", "admin@juice-sh.op") is False


def test_generate_mock_stl_asset():
    """Verify diagnostic STL 3D geometry structure."""
    stl = generate_mock_stl_asset()
    assert b"solid JuiceShop" in stl
    assert b"endsolid JuiceShop" in stl
    assert b"facet normal" in stl


def test_generate_diagnostic_multipart_body():
    """Verify RFC 7578 multipart body construction."""
    body = generate_diagnostic_multipart_body(
        boundary="TEST_BOUNDARY_123",
        field_name="file",
        filename="test.xml",
        content_type="application/xml",
        file_bytes=b"<test/>",
    )
    assert b"--TEST_BOUNDARY_123" in body
    assert b'name="file"; filename="test.xml"' in body
    assert b"Content-Type: application/xml" in body
    assert b"<test/>" in body


def test_generate_file_upload_probes():
    """Verify file upload probe generation."""
    probes = generate_file_upload_probes("http://127.0.0.1:3000", auth_token="jwt.test.token")
    assert len(probes) == 3
    names = [p.challenge_name for p in probes]
    assert "uploadSizeChallenge" in names
    assert "uploadTypeChallenge" in names
    assert "deprecatedInterfaceChallenge" in names

    for p in probes:
        assert p.endpoint.endswith("/file-upload")
        assert p.headers["Authorization"] == "Bearer jwt.test.token"
        assert p.file_field == "file"


def test_generate_static_asset_probes():
    """Verify static asset probe generation."""
    probes = generate_static_asset_probes("http://127.0.0.1:3000")
    assert len(probes) == 5
    names = [p.challenge_name for p in probes]
    assert "missingEncodingChallenge" in names
    assert "retrieveBlueprintChallenge" in names
    assert "forgottenDevBackupChallenge" in names
    assert "misplacedSignatureFileChallenge" in names
    assert "privacyPolicyProofChallenge" in names


def test_generate_document_business_logic_probes():
    """Verify document business logic probe generation."""
    probes = generate_document_business_logic_probes("http://127.0.0.1:3000", auth_token="jwt.token")
    assert len(probes) == 3
    names = [p.challenge_name for p in probes]
    assert "dataExportChallenge" in names
    assert "freeDeluxeChallenge" in names
    assert "changeProductChallenge" in names


def test_generate_all_file_integrity_probes():
    """Verify full suite of probes."""
    probes = generate_all_file_integrity_probes("http://127.0.0.1:3000", auth_token="token")
    assert len(probes) == 11


def test_evaluate_upload_and_deprecated_probes():
    """Verify evaluation of upload size, type, and deprecated interface."""
    probes = generate_file_upload_probes("http://127.0.0.1:3000")
    size_probe = next(p for p in probes if p.challenge_name == "uploadSizeChallenge")
    type_probe = next(p for p in probes if p.challenge_name == "uploadTypeChallenge")
    dep_probe = next(p for p in probes if p.challenge_name == "deprecatedInterfaceChallenge")

    # Upload size confirmed on 204 or 200
    res_size = evaluate_file_integrity_result(size_probe, '{"status":"success"}', 204)
    assert res_size.confirmed is True
    assert len(res_size.findings) == 1
    assert res_size.findings[0].severity == "High"

    # Upload type confirmed on 200
    res_type = evaluate_file_integrity_result(type_probe, '{"status":"ok"}', 200)
    assert res_type.confirmed is True

    # Deprecated interface confirmed on 200
    res_dep = evaluate_file_integrity_result(dep_probe, "<order/>", 200)
    assert res_dep.confirmed is True
    assert res_dep.findings[0].severity == "Medium"

    # Rejection on 400
    res_rejected = evaluate_file_integrity_result(size_probe, "File too large", 400)
    assert res_rejected.confirmed is False


def test_evaluate_static_asset_probes():
    """Verify evaluation of blueprint, backup, and signature asset probes."""
    probes = generate_static_asset_probes("http://127.0.0.1:3000")
    bp_probe = next(p for p in probes if p.challenge_name == "retrieveBlueprintChallenge")
    bak_probe = next(p for p in probes if p.challenge_name == "forgottenDevBackupChallenge")

    # Blueprint 200
    res_bp = evaluate_file_integrity_result(bp_probe, "solid JuiceShop\n", 200)
    assert res_bp.confirmed is True
    assert res_bp.findings[0].vulnerability_type == FileIntegrityVulnerabilityType.BLUEPRINT_DISCLOSURE

    # Dev backup 200
    res_bak = evaluate_file_integrity_result(bak_probe, '{"name":"juice-shop"}', 200)
    assert res_bak.confirmed is True
    assert res_bak.findings[0].vulnerability_type == FileIntegrityVulnerabilityType.DEV_BACKUP_DISCLOSURE

    # Missing route 404
    res_404 = evaluate_file_integrity_result(bp_probe, "Not Found", 404)
    assert res_404.confirmed is False


def test_evaluate_document_business_logic():
    """Verify evaluation of GDPR export, deluxe membership, and product edit."""
    probes = generate_document_business_logic_probes("http://127.0.0.1:3000")
    gdpr_probe = next(p for p in probes if p.challenge_name == "dataExportChallenge")
    deluxe_probe = next(p for p in probes if p.challenge_name == "freeDeluxeChallenge")
    prod_probe = next(p for p in probes if p.challenge_name == "changeProductChallenge")

    # GDPR export success
    res_gdpr = evaluate_file_integrity_result(gdpr_probe, '{"userData": {"email":"admin@juice-sh.op"}}', 200)
    assert res_gdpr.confirmed is True
    assert res_gdpr.findings[0].severity == "Critical"

    # Deluxe membership success
    res_deluxe = evaluate_file_integrity_result(deluxe_probe, '{"status":"success","data":{"role":"deluxe"}}', 200)
    assert res_deluxe.confirmed is True
    assert res_deluxe.findings[0].severity == "High"

    # Product tampering success
    res_prod = evaluate_file_integrity_result(prod_probe, '{"status":"success","description":"<a href=\\"https://owasp.slack.com\\">More...</a>"}', 200)
    assert res_prod.confirmed is True


def test_validation_facts_file_integrity():
    """Verify validation_result_facts extraction for file integrity endpoints."""
    # 1. File upload
    facts_upload = validation_result_facts(
        tool="local_http_fetch",
        command="local_http_fetch -m POST http://127.0.0.1:3000/file-upload",
        output="HTTP/1.1 204 No Content\r\n\r\n",
        target_url="http://127.0.0.1:3000/file-upload",
        http_status=204,
    )
    assert len(facts_upload) >= 1
    assert any(f["type"] == "file_upload_confirmed" and f["validator_id"] == "file_integrity_probe" for f in facts_upload)

    # 2. STL blueprint leak
    facts_stl = validation_result_facts(
        tool="local_http_fetch",
        command="local_http_fetch http://127.0.0.1:3000/assets/public/images/products/JuiceShop.stl",
        output="HTTP/1.1 200 OK\r\n\r\nsolid JuiceShop",
        target_url="http://127.0.0.1:3000/assets/public/images/products/JuiceShop.stl",
        http_status=200,
    )
    assert any(f["type"] == "file_static_leak_confirmed" and f["validator_id"] == "file_integrity_probe" for f in facts_stl)

    # 3. GDPR data export
    facts_gdpr = validation_result_facts(
        tool="local_http_fetch",
        command="local_http_fetch -m POST http://127.0.0.1:3000/rest/data-export",
        output='HTTP/1.1 200 OK\r\n\r\n{"userData":{}}',
        target_url="http://127.0.0.1:3000/rest/data-export",
        http_status=200,
    )
    assert any(f["type"] == "file_data_export_confirmed" and f["validator_id"] == "file_integrity_probe" for f in facts_gdpr)

    # 4. Deluxe membership
    facts_deluxe = validation_result_facts(
        tool="local_http_fetch",
        command="local_http_fetch -m POST http://127.0.0.1:3000/rest/deluxe-membership",
        output='HTTP/1.1 200 OK\r\n\r\n{"data":{}}',
        target_url="http://127.0.0.1:3000/rest/deluxe-membership",
        http_status=200,
    )
    assert any(f["type"] == "file_deluxe_membership_confirmed" and f["validator_id"] == "file_integrity_probe" for f in facts_deluxe)

    # 5. Product tampering
    facts_prod = validation_result_facts(
        tool="local_http_fetch",
        command="local_http_fetch -m PUT http://127.0.0.1:3000/api/Products/9",
        output='HTTP/1.1 200 OK\r\n\r\n{"status":"success"}',
        target_url="http://127.0.0.1:3000/api/Products/9",
        http_status=200,
    )
    assert any(f["type"] == "file_product_tampering_confirmed" and f["validator_id"] == "file_integrity_probe" for f in facts_prod)


def test_validator_registry_and_categories():
    """Verify validator registration in registry and category mappings."""
    assert "file_integrity_probe" in VALIDATOR_REGISTRY
    assert VALIDATOR_REGISTRY["file_integrity_probe"]["kind"] == "validation"

    assert CATEGORY_TO_VALIDATOR_MAP.get("file_integrity") == "file_integrity_probe"
    assert CATEGORY_TO_VALIDATOR_MAP.get("upload_validation") == "file_integrity_probe"
    assert CATEGORY_TO_VALIDATOR_MAP.get("document_security") == "file_integrity_probe"


def test_recon_scheduler_priority_10_blueprint():
    """Verify BugBountyScheduler emits file integrity probe when authenticated."""
    state = MissionState(goal="Pentest", target="127.0.0.1:3000", full_pentest_mode=True)
    test_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxfX0.sig"
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    found_priority_10 = False
    for _ in range(150):
        step = BugBountyScheduler.schedule_next_step(state)
        if step is None:
            break
        state.steps.append(step)

        if "Autonomous File Integrity Audit" in step.description or "JuiceShop.stl" in step.command:
            found_priority_10 = True
            break

    assert found_priority_10 is True, "Expected Priority 10 File Integrity audit step in scheduler"

