"""LLM gate: the agent's only route to the host's Ollama.

Allows exactly POST /v1/chat/completions with a JSON object body up to MAX_BODY bytes, and
rewrites its "model" to GATE_MODEL (the run's model). Everything else gets 403, so the agent
cannot pull/push/delete models or reach any other Ollama endpoint. Stdlib only.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CHAT_PATH = "/v1/chat/completions"
MAX_BODY = 8 * 1024 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
UPSTREAM = os.environ.get("GATE_UPSTREAM", "http://host.docker.internal:11434")
MODEL = os.environ.get("GATE_MODEL", "")
TIMEOUT_S = 900


def decide(method: str, path: str, body: bytes, model: str) -> tuple[int, bytes]:
    """(200, body to forward) or (error status, reason)."""
    if method != "POST" or path != CHAT_PATH or not model:
        return 403, b"forbidden: only POST /v1/chat/completions"
    if len(body) > MAX_BODY:
        return 413, b"request body too large"
    try:
        req = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return 400, b"body is not JSON"
    if not isinstance(req, dict):
        return 400, b"body is not a JSON object"
    req["model"] = model
    return 200, json.dumps(req).encode()


def forward(body: bytes) -> tuple[int, bytes, str]:
    """POST an allowed chat body upstream: (status, body, content type); failures -> 502."""
    up = urllib.request.Request(
        UPSTREAM + CHAT_PATH, data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(up, timeout=TIMEOUT_S) as r:
            data = r.read(MAX_RESPONSE + 1)
            if len(data) > MAX_RESPONSE:
                return 502, b"upstream response too large", "text/plain"
            return r.status, data, r.headers.get("Content-Type", "application/json")
    except urllib.error.HTTPError as e:
        return e.code, e.read(MAX_RESPONSE), "text/plain"
    except (urllib.error.URLError, OSError) as e:  # incl. timeouts and connection resets
        return 502, f"upstream error: {e}".encode(), "text/plain"


class Handler(BaseHTTPRequestHandler):
    timeout = 300  # idle/slow clients cannot hold a thread forever

    def _reply(self, status: int, body: bytes, ctype: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self._reply(413 if length > MAX_BODY else 400, b"bad Content-Length")
            return
        body = self.rfile.read(length) if self.command == "POST" else b""
        status, out = decide(self.command, self.path, body, MODEL)
        if status != 200:
            self._reply(status, out)
            return
        self._reply(*forward(out))

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _handle


def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 11434
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()  # all ifaces: container-only
    return 0


if __name__ == "__main__":
    sys.exit(main())
