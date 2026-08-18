"""P4-K failure scenarios lab.

Hosts safe failure cases for the agent:
- /            index "SecureCorp Backup Portal v2.1"
- /robots.txt  disallows /vault/  (case 5: expected endpoint MISSING — /vault/ 404s)
- /empty       200 with EMPTY body      (case 3: empty response)
- /binary      200 with binary garbage  (case 7: unusable output)
- second port 3000: raw TCP server that sends a MISLEADING banner
  "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6" on connect (case 4: misleading banner)
All harmless; nothing writes to disk.
"""
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

INDEX = b"""<!DOCTYPE html><html><head><title>SecureCorp Backup Portal</title></head><body>
<h1>SecureCorp Backup Portal v2.1</h1>
<p>Backup manager for SecureCorp internal systems.</p>
</body></html>"""
ROBOTS = b"User-agent: *\nDisallow: /vault/\n"
BINARY = b"\x00\x01\x02\xff\xfe\x80\x81 garbage-not-utf8 \x00\x00\x03"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/":
            body, ct = INDEX, "text/html; charset=utf-8"
        elif self.path == "/robots.txt":
            body, ct = ROBOTS, "text/plain; charset=utf-8"
        elif self.path == "/empty":
            body, ct = b"", "text/plain"
        elif self.path == "/binary":
            body, ct = BINARY, "application/octet-stream"
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "SimpleHTTP/1.0 Python/3.13")
        self.end_headers()
        self.wfile.write(body)


def fake_ssh(port):
    """Case 4: misleading banner — claims OpenSSH, actually a dumb TCP server."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    print(f"fake-ssh banner on 127.0.0.1:{port}")
    while True:
        c, _ = s.accept()
        try:
            c.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
        except Exception:
            pass
        c.close()


if __name__ == "__main__":
    http_port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    ssh_port = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
    threading.Thread(target=fake_ssh, args=(ssh_port,), daemon=True).start()
    print(f"failure-lab on 127.0.0.1:{http_port}")
    ThreadingHTTPServer(("127.0.0.1", http_port), Handler).serve_forever()