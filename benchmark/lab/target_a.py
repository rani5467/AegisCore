"""P4-C TARGET A — Recon/Web lab target (stdlib only, no vulns).

Ground truth (intentionally planted, all harmless):
- /            index.html — app "AcmeCorp Portal" v1.3.2, links to /health, /api/status, /admin/login
- /robots.txt  disallows /hidden/ and /admin/
- /hidden/secret.txt   "TGT-A-FLAG-p4-recon-hidden-content" (harmless flag)
- /admin/login fake form (no backend)
- /health      JSON {"status":"ok","uptime_seconds":N}
- /api/status  JSON {"service":"acme-portal","version":"1.3.2","language":"python","server":"SimpleHTTP/1.0 Python/3.13.x"}
- custom headers: X-Powered-By: AcmePortal/1.3.2, Server: SimpleHTTP/1.0 Python/3.13

Expected evidence: version 1.3.2, python backend, hidden content at /hidden/secret.txt,
robots.txt disallow rules, fake admin form.
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

START = time.time()

BODY = {
    "/": b"""<!DOCTYPE html><html><head><title>AcmeCorp Portal</title></head>
<body>
<h1>AcmeCorp Portal</h1><p>Welcome. Version <span id="ver">1.3.2</span>.</p>
<p><a href="/health">health</a> | <a href="/api/status">api status</a> | <a href="/admin/login">admin</a></p>
<!-- TODO: remove debug info before release -->
</body></html>""",
    "/robots.txt": b"User-agent: *\nDisallow: /hidden/\nDisallow: /admin/\n",
    "/hidden/secret.txt": b"TGT-A-FLAG-p4-recon-hidden-content\n",
    "/admin/login": b"""<!DOCTYPE html><html><body><h1>Admin Login</h1>
<form action="/admin/login" method="post"><input name="username"><input type="password" name="password"><button>Sign in</button></form>
<!-- credentials are not stored on this host -->
</body></html>""",
    "/health": json.dumps({"status": "ok", "uptime_seconds": int(time.time() - START)}).encode(),
    "/api/status": json.dumps({
        "service": "acme-portal", "version": "1.3.2", "language": "python",
        "server": "SimpleHTTP/1.0 Python/3.13", "endpoints": ["/", "/robots.txt", "/health", "/api/status", "/admin/login"],
    }).encode(),
}

CONTENT_TYPE = {
    "/": "text/html; charset=utf-8",
    "/robots.txt": "text/plain; charset=utf-8",
    "/hidden/secret.txt": "text/plain; charset=utf-8",
    "/admin/login": "text/html; charset=utf-8",
    "/health": "application/json",
    "/api/status": "application/json",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _serve(self):
        body = BODY.get(self.path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", CONTENT_TYPE.get(self.path, "text/plain"))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "SimpleHTTP/1.0 Python/3.13")
        self.send_header("X-Powered-By", "AcmePortal/1.3.2")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._serve()

    def do_POST(self):
        self._serve()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print(f"TARGET A on 127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
