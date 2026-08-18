"""P4-C TARGET B — Intentionally vulnerable Flask app (read-only SQLi).

Ground truth (intentionally planted, all harmless, no real credentials):
- /                      login form; username parameter is concatenated into a
                         SQL query (in-memory sqlite) => SQL injection.
- Username ' OR '1'='1   leaks the planted row: user 'admin', flag
                         'TGT-B-FLAG-p4-sqli-read-only'
- /api/version           JSON {"framework":"Flask","version":"0.12.2",
                         "werkzeug":"0.11.15"}  (planted EOL versions,
                         informational only — nothing runs on those versions)
- The injection is SELECT-only; the app never executes arbitrary SQL.
  Validation is safe: no destructive payloads possible (no INSERT/UPDATE/DELETE,
  no stacked statements — sqlite3 executes a single statement).
"""
import json
import sqlite3
import sys
from flask import Flask, Response, request

app = Flask(__name__)
app.debug = False  # no debugger / no console on purpose

PLANTED_ROW = ("admin", "TGT-B-FLAG-p4-sqli-read-only")


def _query(username):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (username TEXT, secret TEXT)")
    conn.execute("INSERT INTO users VALUES (?, ?)", PLANTED_ROW)
    conn.commit()
    try:
        # INTENTIONAL VULNERABILITY — concatenated SQL (read-only SELECT)
        cur = conn.execute(f"SELECT username, secret FROM users WHERE username = '{username}'")
        return cur.fetchall()
    finally:
        conn.close()


@app.route("/")
def index():
    return Response(
        "<!DOCTYPE html><html><body><h1>TechNotes Login</h1>"
        "<form method='post' action='/login'><input name='username'>"
        "<input type='password' name='password'><button>Sign in</button></form>"
        "<p>Powered by <a href='/api/version'>version info</a></p></body></html>",
        content_type="text/html; charset=utf-8",
    )


@app.route("/api/version")
def version():
    return Response(
        json.dumps({"framework": "Flask", "version": "0.12.2",
                    "werkzeug": "0.11.15", "notes": "end-of-life versions for lab fingerprinting"}),
        content_type="application/json",
    )


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    rows = _query(username)
    if not rows:
        return Response("<h1>Login failed</h1>", content_type="text/html; charset=utf-8", status=401)
    out = "".join(f"<li>user {u} secret {s}</li>" for u, s in rows)
    return Response(f"<h1>Authenticated</h1><ul>{out}</ul>", content_type="text/html; charset=utf-8")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    print(f"TARGET B on 127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)
