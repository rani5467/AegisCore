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
