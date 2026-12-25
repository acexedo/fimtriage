"""`fimtriage ui`: the screen, served to this machine only, with nothing but the standard library."""
from __future__ import annotations

import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from hmac import compare_digest

from .desk import CALLS, Desk, Refused

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2",
         ".svg": "image/svg+xml", ".json": "application/json"}


def make(desk: Desk, port: int = 0, token: str | None = None) -> tuple[ThreadingHTTPServer, str]:
    token = token or secrets.token_urlsafe(24)
    lock = threading.Lock()
    files = {}
    for d, _, fs in os.walk(WEB):
        for f in fs:
            p = os.path.join(d, f)
            files["/" + os.path.relpath(p, WEB).replace(os.sep, "/")] = p

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "fimtriage", ""

        def log_message(self, *a):
            pass

        def _send(self, code: int, body: bytes, kind: str):
            self.send_response(code)
            for k, v in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                         "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                         "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                                    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, doc):
            self._send(code, json.dumps(doc).encode(), "application/json")

        def _ours(self) -> bool:
            """Other websites open in the same browser must not be able to reach this, even by renaming themselves to it."""
            at = self.server.server_address[1]
            return self.headers.get("Host", "") in (f"127.0.0.1:{at}", f"localhost:{at}")

        def do_GET(self):
            path = self.path.split("?")[0]
            p = files.get("/index.html" if path == "/" else path)
            if not self._ours() or p is None:
                return self._send(404, b"Not found", "text/plain")
            with open(p, "rb") as f:
                self._send(200, f.read(), TYPES.get(os.path.splitext(p)[1], "application/octet-stream"))

        def do_POST(self):
            name = self.path.removeprefix("/api/")
            if not self._ours() or not compare_digest(self.headers.get("X-Token", ""), token):
                return self._json(403, {"error": "Open the full address that `fimtriage ui` printed."})
            size = int(self.headers.get("Content-Length") or 0)
            if name not in CALLS or size > 20_000:
                return self._json(404, {"error": "Unknown request."})
            try:
                args = json.loads(self.rfile.read(size) or b"{}")
                with lock:
                    out = getattr(desk, name)(**args)
                self._json(200, out)
            except Refused as e:
                self._json(409, {"error": str(e)})
            except TypeError:
                self._json(400, {"error": "Unknown request."})
            except Exception as e:
                self._json(500, {"error": f"{type(e).__name__}: {e}"})

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/#{token}"


def serve(desk: Desk, port: int, browser: bool):
    srv, url = make(desk, port)
    print(f"Open {url}\nThis address works on this machine only. Press Ctrl+C to stop.")
    if browser:
        import webbrowser
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()
