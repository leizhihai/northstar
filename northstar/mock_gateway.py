"""Local mock Fly.io Sprites Gateway for reproducible end-to-end testing.

Mirrors the official gateway contract:
  GET  /v1/gateway/list
  POST /v1/gateway/github/<conn_id>/repos/<owner>/<repo>/issues
  GET  /v1/gateway/github/<conn_id>/repos/<owner>/<repo>/issues
  ANY  blocked path -> 403 forbidden — endpoint not allowed

Explicitly asserts that incoming requests carry NO Authorization header,
proving the calling Sprite never holds provider tokens.
"""

from __future__ import annotations

import fnmatch
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List


class MockSpritesGateway:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        connection_id: str = "conn_gh_mock_001",
        allowed_endpoints: List[str] | None = None,
        blocked_endpoints: List[str] | None = None,
    ) -> None:
        self.connection_id = connection_id
        self.allowed_endpoints = allowed_endpoints or ["/repos/*/issues", "/repos/*/issues/*"]
        self.blocked_endpoints = blocked_endpoints or ["/admin*", "/orgs/*/settings*"]
        self.received_requests: List[Dict[str, Any]] = []
        self.created_issues: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer((host, port), self._make_handler())
        self.host, self.port = self._server.server_address
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1/gateway"

    def start(self) -> "MockSpritesGateway":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread:
            self._thread.join(timeout=3)

    def _is_path_allowed(self, path: str) -> tuple[bool, str]:
        for rule in self.blocked_endpoints:
            if fnmatch.fnmatchcase(path, rule):
                return False, f"403 forbidden — endpoint blocked by rule {rule}"
        for rule in self.allowed_endpoints:
            if fnmatch.fnmatchcase(path, rule):
                return True, f"allowed by {rule}"
        return False, "403 forbidden — connection denies endpoint by default"

    def _make_handler(self):
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _handle_gateway(self, method: str) -> None:
                had_auth_header = any(
                    k.lower() in {"authorization", "x-github-token", "x-api-key"}
                    for k in self.headers.keys()
                )
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length) if length > 0 else b""
                parsed_body = json.loads(raw_body.decode("utf-8")) if raw_body else None

                with parent._lock:
                    parent.received_requests.append(
                        {
                            "method": method,
                            "path": self.path,
                            "had_auth_header": had_auth_header,
                            "body": parsed_body,
                        }
                    )

                if self.path == "/v1/gateway/list" and method == "GET":
                    self._send_json(
                        200,
                        {
                            "connections": [
                                {
                                    "provider": "github",
                                    "connection_id": parent.connection_id,
                                    "gateway_base_url": f"{parent.base_url}/github/{parent.connection_id}",
                                }
                            ]
                        },
                    )
                    return

                prefix = f"/v1/gateway/github/{parent.connection_id}"
                if not self.path.startswith(prefix):
                    self._send_json(403, {"error": "403 forbidden — connection denies all sprites by default"})
                    return

                if had_auth_header:
                    self._send_json(
                        400,
                        {"error": "Unexpected credential header received from Sprite. Connectors hold tokens off-Sprite."},
                    )
                    return

                provider_path = self.path[len(prefix):] or "/"
                allowed, reason = parent._is_path_allowed(provider_path)
                if not allowed:
                    self._send_json(403, {"error": reason})
                    return

                if method == "POST" and provider_path.endswith("/issues"):
                    with parent._lock:
                        issue_num = len(parent.created_issues) + 1
                        repo = provider_path.removeprefix("/repos/").removesuffix("/issues")
                        issue = {
                            "number": issue_num,
                            "title": (parsed_body or {}).get("title", ""),
                            "body": (parsed_body or {}).get("body", ""),
                            "labels": (parsed_body or {}).get("labels", []),
                            "html_url": f"https://github.com/{repo}/issues/{issue_num}",
                            "via_mock_sprites_gateway": True,
                        }
                        parent.created_issues.append(issue)
                    self._send_json(201, issue)
                    return

                if method == "GET" and provider_path.endswith("/issues"):
                    with parent._lock:
                        items = list(parent.created_issues)
                    self._send_json(200, {"items": items})
                    return

                self._send_json(404, {"error": f"No mock route for {method} {provider_path}"})

            def do_GET(self) -> None:  # noqa: N802
                self._handle_gateway("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle_gateway("POST")

            def do_DELETE(self) -> None:  # noqa: N802
                self._handle_gateway("DELETE")

        return Handler


if __name__ == "__main__":
    gw = MockSpritesGateway(host="127.0.0.1", port=8091).start()
    print(f"Mock Sprites Gateway listening at {gw.base_url} (conn_id={gw.connection_id})")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        gw.stop()
