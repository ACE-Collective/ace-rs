"""Serve synthetic responses for one investigation on a private loopback port."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import secrets
import threading
from urllib.parse import parse_qs, urlsplit
from uuid import UUID


MAX_TRANSCRIPT_BYTES = 100000

ROUTES = {
    ("GET", "/api/health/v1/ping"),
    ("GET", "/api/ai/v1/alerts/{id}"),
    ("GET", "/api/ai/v1/alerts/{id}/observables"),
    ("GET", "/api/ai/v1/backends"),
    ("GET", "/api/ai/v1/events/{event}"),
    ("GET", "/api/ai/v1/export/alerts"),
    ("POST", "/api/ai/v1/query/{backend}"),
    ("POST", "/api/ai/v1/search/alerts"),
    ("POST", "/api/ai/v1/search/similar"),
}


class Handler(BaseHTTPRequestHandler):
    timeout = 3

    def log_message(self, *args):
        pass  # The trial records the requests in JSON.

    def answer(self, path, query, body):
        if self.headers.get("Authorization") != "Bearer " + self.server.token:
            return 401, {"error": "Invalid token"}
        for method, route in ROUTES:
            if re.fullmatch(re.sub(r"{\w+}", "[^/]+", route), path):
                if method != self.command:
                    return 405, {"error": "Wrong method"}
                break
        else:
            return 404, {"error": "Unknown route"}
        if method == "POST":
            if not isinstance(body, dict):
                return 400, {"error": "Expected a JSON object"}
            field = "alert_uuid" if route.endswith("/similar") else "query"
            if not route.endswith("/alerts") and not isinstance(body.get(field), str):
                return 400, {"error": f"Expected {field}"}
        after = parse_qs(query).get("after")
        key = path if not after else f"{path}?after={after[0]}"
        if key not in self.server.responses:
            return 404, {"error": "No fixture for this request"}
        response = self.server.responses[key]
        if route.endswith("/similar"):
            # Python strips stray hyphens that the API's UUID parser rejects.
            source = UUID(body["alert_uuid"])
            if body["alert_uuid"].lower() not in (str(source), source.hex, source.urn, f"{{{source}}}"):
                return 400, {"error": "Invalid alert UUID"}
            if source != UUID(response["query"]):
                return 404, {"error": "No fixture for this alert"}
        return 200, response

    def respond(self):
        url = urlsplit(self.path)
        body = None
        try:
            size = int(self.headers.get("Content-Length", 0))
            # Consume rejected requests within the trial limit so the client receives the 400.
            if not 0 <= size <= MAX_TRANSCRIPT_BYTES:
                raise ValueError
            if size:
                body = json.loads(self.rfile.read(size))
            if size > 65536:
                raise ValueError
            status, data = self.answer(url.path, url.query, body)
        except ValueError:
            status, data = 400, {"error": "Invalid body"}
        self.server.calls.append(dict(method=self.command, path=url.path, query=url.query,
                                      body=body, status=status))
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = respond


@contextmanager
def serve(responses: dict, config: Path, log: Path):
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.token = secrets.token_urlsafe(32)
        server.responses = responses
        server.calls = []
        config.write_text(json.dumps(dict(base_url=f"http://127.0.0.1:{server.server_port}",
                                          token=server.token)))
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join(timeout=4)
            log.write_text(json.dumps(server.calls, indent=2))
