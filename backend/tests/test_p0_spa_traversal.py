"""P0-1 regression: SPA catch-all must never serve files outside the frontend dist.

The audit proved that embedded ``..`` segments delivered raw over the wire
(e.g. ``GET /a/../secret.txt`` with ``curl --path-as-is``) resolve outside
REACT_DIST / PROJECT_ROOT in ``serve_spa``.

TestClient/httpx normalizes dot segments CLIENT-side, hiding the bug — so the
traversal cases below invoke the ASGI app directly with a raw path scope,
exactly what uvicorn hands to the router.
"""
import pathlib

from app.main import REACT_DIST


async def _call_asgi_raw(app, path: str):
    """Invoke the ASGI application with an un-normalized request path."""
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"testserver")],
        "client": ("testclient", 50000),
        "server": ("testserver", 80),
    }
    await app(scope, receive, send)
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return status, body


def _asgi(app, path: str):
    import asyncio
    return asyncio.get_event_loop().run_until_complete(_call_asgi_raw(app, path)) \
        if False else __import__("asyncio").new_event_loop().run_until_complete(
            _call_asgi_raw(app, path))


def test_catchall_route_exists(client):
    r = client.get("/")
    # index may or may not be built; route must respond, not 500
    assert r.status_code in (200, 404)


def test_embedded_dotdot_escape_denied(tmp_path, monkeypatch):
    import app.main as main_mod

    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "asset.txt").write_text("asset")
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET-CONTENTS")

    monkeypatch.setattr(main_mod, "REACT_DIST", dist)
    monkeypatch.setattr(main_mod, "PROJECT_ROOT", tmp_path)

    # Raw path: dist/x/../secret.txt resolves to tmp_path/secret.txt — outside.
    status, body = _asgi(main_mod.app, "/x/../secret.txt")
    assert status == 404, (status, body[:100])
    assert b"TOPSECRET" not in body


def test_multi_level_dotdot_escape_denied(tmp_path, monkeypatch):
    import app.main as main_mod

    dist = tmp_path / "dist"
    dist.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("TOPSECRET-CONTENTS")

    monkeypatch.setattr(main_mod, "REACT_DIST", dist)
    monkeypatch.setattr(main_mod, "PROJECT_ROOT", tmp_path)

    for probe in (
        "/a/../../outside.txt",
        "/a/b/../../../outside.txt",
        "/%2e%2e/outside.txt",
        "/..%2foutside.txt",
        "/a/%2e%2e/%2e%2e/outside.txt",
    ):
        status, body = _asgi(main_mod.app, probe)
        assert status == 404, probe
        assert b"TOPSECRET" not in body, probe


def test_encoded_traversal_via_client_denied(client, tmp_path, monkeypatch):
    """Encoded forms survive client transport — assert via normal TestClient too."""
    import app.main as main_mod

    dist = tmp_path / "dist"
    dist.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("TOPSECRET-CONTENTS")

    monkeypatch.setattr(main_mod, "REACT_DIST", dist)
    monkeypatch.setattr(main_mod, "PROJECT_ROOT", tmp_path)

    for probe in ("/%2e%2e/outside.txt", "/..%2foutside.txt"):
        r = client.get(probe)
        assert r.status_code == 404, probe
        assert b"TOPSECRET" not in r.content, probe


def test_legit_files_still_served(client, tmp_path, monkeypatch):
    """Containment must not break normal static serving."""
    import app.main as main_mod

    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "favicon.ico").write_bytes(b"\x00\x01icon")
    (dist / "index.html").write_text("<html>ok</html>")

    monkeypatch.setattr(main_mod, "REACT_DIST", dist)
    monkeypatch.setattr(main_mod, "REACT_INDEX", dist / "index.html")
    monkeypatch.setattr(main_mod, "PROJECT_ROOT", dist)

    assert client.get("/favicon.ico").status_code == 200
    assert client.get("/index.html").status_code == 200
    # client-side routing handover still returns index
    r = client.get("/some/spa/route")
    assert r.status_code == 200
    assert b"<html>ok</html>" in r.content


def test_legacy_root_asset_served_when_contained(client, tmp_path, monkeypatch):
    import app.main as main_mod

    dist = tmp_path / "dist"
    dist.mkdir()
    root_dir = tmp_path / "proj"
    root_dir.mkdir()
    (root_dir / "app.js").write_text("//legacy")

    monkeypatch.setattr(main_mod, "REACT_DIST", dist)
    monkeypatch.setattr(main_mod, "PROJECT_ROOT", root_dir)

    assert client.get("/app.js").status_code == 200


class TestLegacyRootAllowlist:
    """F-1: the legacy PROJECT_ROOT static root must serve ONLY its explicit
    filename allowlist — any existing non-hidden project file used to be
    readable by exact path (README.md, docker-compose.yml, backend/hash.txt,
    cyberai.db …) with no traversal required."""

    def _setup(self, client, tmp_path, monkeypatch):
        import app.main as main_mod
        dist = tmp_path / "dist"
        dist.mkdir()
        (dist / "index.html").write_text("<html>idx</html>")
        root_dir = tmp_path / "proj"
        root_dir.mkdir()
        (root_dir / "app.js").write_text("//legacy-ok")
        (root_dir / "style.css").write_text("body{}")
        (root_dir / "secret_canary.txt").write_text("CANARY-NOT-SERVED")
        (root_dir / "cyberai.db").write_text("DB-CANARY")
        sub = root_dir / "backend"
        sub.mkdir()
        (sub / "canary.txt").write_text("SUB-CANARY")
        monkeypatch.setattr(main_mod, "REACT_DIST", dist)
        monkeypatch.setattr(main_mod, "PROJECT_ROOT", root_dir)

    def test_allowlisted_legacy_assets_still_served(self, client, tmp_path, monkeypatch):
        self._setup(client, tmp_path, monkeypatch)
        assert b"//legacy-ok" in client.get("/app.js").content
        assert b"body{}" in client.get("/style.css").content

    def test_non_allowlisted_files_denied(self, client, tmp_path, monkeypatch):
        self._setup(client, tmp_path, monkeypatch)
        for p in ("/secret_canary.txt", "/cyberai.db", "/backend/canary.txt",
                  "/README.md", "/docker-compose.yml"):
            r = client.get(p)
            assert b"CANARY" not in r.content, p
            assert p != "/backend/canary.txt" or "SUB-CANARY".encode() not in r.content

    def test_subdirectory_paths_never_reach_legacy_root(self, client, tmp_path, monkeypatch):
        self._setup(client, tmp_path, monkeypatch)
        # even an allowlisted name inside a subdirectory is not served
        (tmp_path / "proj" / "backend").mkdir(exist_ok=True)
        (tmp_path / "proj" / "backend" / "app.js").write_text("//nope")
        r = client.get("/backend/app.js")
        assert b"//nope" not in r.content
