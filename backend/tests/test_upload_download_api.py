import io
import pytest


def _bind_legacy_workspace(auth_headers: dict) -> dict:
    from app.db import models
    from app.db.session import SessionLocal

    db = SessionLocal()
    try:
        admin = db.query(models.User).filter(models.User.username == "admin").first()
        if admin:
            if not db.query(models.OrganizationMembership).filter(
                models.OrganizationMembership.user_id == admin.id,
                models.OrganizationMembership.organization_id == models.LEGACY_ORG_ID,
            ).first():
                db.add(models.OrganizationMembership(
                    user_id=admin.id,
                    organization_id=models.LEGACY_ORG_ID,
                    role="owner",
                    status="active",
                ))
            if not db.query(models.WorkspaceMembership).filter(
                models.WorkspaceMembership.user_id == admin.id,
                models.WorkspaceMembership.workspace_id == models.LEGACY_WS_ID,
            ).first():
                db.add(models.WorkspaceMembership(
                    user_id=admin.id,
                    workspace_id=models.LEGACY_WS_ID,
                    role="lead",
                ))
            db.commit()
    finally:
        db.close()

    return {
        **auth_headers,
        "X-Organization-ID": models.LEGACY_ORG_ID,
        "X-Workspace-ID": models.LEGACY_WS_ID,
    }


def test_upload_file_and_list_and_download(client, auth_headers, monkeypatch, tmp_path):
    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(tmp_path / "uploads"))
    upload_headers = _bind_legacy_workspace(auth_headers)

    # 1. Upload a test artifact
    file_content = b"TEST_BINARY_ELF_HEADER_DATA_12345"
    files = {"file": ("test_crackme.elf", io.BytesIO(file_content), "application/octet-stream")}
    data = {"category": "binary"}

    res = client.post("/api/v1/upload/file", headers=upload_headers, files=files, data=data)
    assert res.status_code == 200, res.text
    upload_data = res.json()
    assert upload_data["status"] == "success"
    assert upload_data["filename"] == "test_crackme.elf"
    assert upload_data["size"] == len(file_content)
    assert "sha256" in upload_data
    assert "filepath" in upload_data

    stored_name = upload_data["stored_name"]

    # 2. List uploads
    res_list = client.get("/api/v1/upload/list", headers=upload_headers)
    assert res_list.status_code == 200
    files_list = res_list.json()["files"]
    assert any(f["filename"] == stored_name for f in files_list)

    # 3. Download uploaded file
    res_down = client.get(f"/api/v1/upload/download/{stored_name}", headers=upload_headers)
    assert res_down.status_code == 200
    assert res_down.content == file_content


def test_report_generator_list_and_download(client, auth_headers, monkeypatch, tmp_path):
    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(tmp_path / "reports"))
    report_headers = _bind_legacy_workspace(auth_headers)

    # 1. Generate a markdown report
    gen_res = client.post(
        "/api/v1/report/generate",
        headers=report_headers,
        json={"findings_json": '[{"title":"Test Vuln","severity":"high"}]', "title": "Test Assessment", "fmt": "md"}
    )
    assert gen_res.status_code == 200

    # 2. List reports
    list_res = client.get("/api/v1/report/list", headers=report_headers)
    assert list_res.status_code == 200
    reports = list_res.json()["reports"]
    assert isinstance(reports, list)
    assert len(reports) > 0

    latest = reports[0]

    # 3. Download report file
    down_res = client.get(f"/api/v1/report/download/{latest}", headers=report_headers)
    assert down_res.status_code == 200
    assert len(down_res.content) > 0
