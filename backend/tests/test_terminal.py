def test_terminal_blocked_command(client, auth_headers):
    """Commands like sudo, bash, sh should be blocked."""
    response = client.post("/api/terminal/exec", json={
        "command": "sudo rm -rf /"
    }, headers=auth_headers)
    data = response.json()
    assert data["status"] == "blocked"

def test_terminal_blocked_bash(client, auth_headers):
    response = client.post("/api/terminal/exec", json={
        "command": "bash -c 'echo pwned'"
    }, headers=auth_headers)
    data = response.json()
    assert data["status"] == "blocked"

def test_terminal_empty_command(client, auth_headers):
    response = client.post("/api/terminal/exec", json={
        "command": ""
    }, headers=auth_headers)
    assert response.status_code == 200

def test_terminal_no_auth(client):
    response = client.post("/api/terminal/exec", json={
        "command": "nmap -sn 127.0.0.1"
    })
    assert response.status_code == 401


class TestF7DenialPath:
    """F-7: gate-denied commands crashed with UnboundLocalError (the WS
    `broadcast` import lived inside the sibling ALLOWED_COMMANDS branch,
    making it a local for the whole function). Every denial must return
    the graceful blocked payload — and still deny."""

    def test_gate_denied_ssh_returns_blocked_not_500(self, client, auth_headers):
        r = client.post("/api/terminal/exec", json={
            "command": "ssh attacker@10.9.9.9 id"}, headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "blocked"

    def test_ssrf_policy_denial_returns_blocked(self, client, auth_headers):
        r = client.post("/api/terminal/exec", json={
            "command": "curl http://169.254.169.254/latest"}, headers=auth_headers)
        assert r.status_code == 200
        assert r.json()["status"] == "blocked"
