"""A small server that only this computer, and only the opened browser tab, can use."""
from __future__ import annotations

import hmac
import json
import secrets
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from .service import NotListed, Service

STATIC = Path(__file__).resolve().parent / "static"
FILES = {"/": ("index.html", "text/html; charset=utf-8"),
         "/app.css": ("app.css", "text/css; charset=utf-8"),
         "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/content.js": ("content.js", "text/javascript; charset=utf-8")}
MAX_BODY = 2_000_000
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store", "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Kelinix"
    sys_version = ""
    timeout = 20
    server: LocalServer

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        for key, value in HEADERS.items():
            self.send_header(key, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: dict) -> None:
        self._send(status, json.dumps(data).encode("utf-8"), "application/json")

    def _same_site(self) -> bool:
        """Stops other websites, including ones that point their name at 127.0.0.1."""
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        return host in self.server.hosts and (origin is None or origin == f"http://{host}")

    def _has_token(self) -> bool:
        given = self.headers.get("X-Kelinix-Token", "")
        return hmac.compare_digest(given.encode("utf-8", "replace"), self.server.token.encode())

    def do_GET(self) -> None:
        if not self._same_site():
            return self._json(403, {"error": "This page only works from this computer."})
        if self.path in FILES:
            name, content_type = FILES[self.path]
            return self._send(200, (STATIC / name).read_bytes(), content_type)
        if self.path == "/api/state":
            if not self._has_token():
                return self._json(401, {"error": "Open the page again from run_ui.py."})
            return self._json(200, self.server.service.state())
        return self._json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        self.close_connection = True      # an unread body must not become a new request
        if not self._same_site():
            return self._json(403, {"error": "This page only works from this computer."})
        if not self._has_token():
            return self._json(401, {"error": "Open the page again from run_ui.py."})
        if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
            return self._json(415, {"error": "Expected JSON."})
        actions = {"/api/scan": self.server.service.scan,
                   "/api/propose": self.server.service.propose,
                   "/api/review": self.server.service.review,
                   "/api/decide": self.server.service.decide,
                   "/api/evaluate": self.server.service.evaluate,
                   "/api/run": self.server.service.run,
                   "/api/verdict": self.server.service.verdict,
                   "/api/proposal": self.server.service.decide_proposal,
                   "/api/export": self.server.service.export}
        if self.path not in actions and self.path != "/api/stop":
            return self._json(404, {"error": "Not found."})
        length = self.headers.get("Content-Length", "")
        if not length.isascii() or not length.isdigit():
            return self._json(411, {"error": "Missing length."})
        if int(length) > MAX_BODY:
            return self._json(413, {"error": "That is too large."})
        try:
            data = json.loads(self.rfile.read(int(length)))
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
            if self.path == "/api/stop":
                self._json(200, {"stopped": True})
                Thread(target=self.server.shutdown, daemon=True).start()
                return None
            return self._json(200, actions[self.path](data))
        except NotListed as err:           # there is nothing by that name to work on
            return self._json(404, {"error": str(err)})
        except (ValueError, OSError, RecursionError) as err:
            return self._json(400, {"error": str(err) or "The request could not be completed."})
        except Exception:                  # keep serving; details stay in the VS Code panel
            traceback.print_exc(file=sys.stderr)
            return self._json(500, {"error": "Unexpected problem. See the VS Code panel."})

    def log_message(self, *_args) -> None:
        """Requests are not logged."""


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, service: Service, port: int = 0):
        super().__init__(("127.0.0.1", port), Handler)
        self.service = service
        self.token = secrets.token_urlsafe(32)
        self.hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}

    @property
    def url(self) -> str:
        # The part after # stays in the browser; it is never sent in a request line.
        return f"http://127.0.0.1:{self.server_port}/#token={self.token}"
