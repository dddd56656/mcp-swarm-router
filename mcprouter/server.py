"""Zero-dependency HTTP traffic inspector API & static UI server."""

from __future__ import annotations

import json
import mimetypes
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .cassette import (
    CassetteRecorder,
    CassetteReplayer,
    replay_compare,
    verify_cassette,
    verify_cassette_lines,
)
from .gateway import MCPGateway
from .protocol import ERR_FORBIDDEN, ERR_LIMIT_OR_UNAVAILABLE, canonical_json

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _seed_demo_traffic(gateway: MCPGateway) -> None:
    """Populate realistic initial traffic so the inspector UI is rich on first load."""
    gateway.invoke("math.add", {"a": 19, "b": 23}, role="viewer")
    gateway.invoke("notes.get", {"id": "oncall-101"}, role="developer")
    gateway.invoke("ops.status", {"service": "core"}, role="viewer")
    gateway.invoke("ops.logs", {"service": "core", "lines": 3}, role="developer")
    # Intentional RBAC deny example for the audit timeline
    gateway.invoke("ops.deploy", {"service": "core", "version": "v2.4.0", "token": "sk-demo-0000111122223333"}, role="viewer")
    gateway.invoke("notes.write", {"id": "incident-1", "title": "Auth Note", "content": "Contact bob@example.com token sk-demo-abcdef1234567890"}, role="developer")


def create_inspector_server(
    gateway: MCPGateway,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    seed_demo: bool = False,
) -> ThreadingHTTPServer:
    """Create a configured ``ThreadingHTTPServer`` serving the MCP Inspector UI."""
    if seed_demo and gateway.policy.audit_log.summary()["total_events"] == 0:
        _seed_demo_traffic(gateway)

    class InspectorHandler(BaseHTTPRequestHandler):
        server_version = "mcp-swarm-router/0.1.0"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Keep stdout/stderr quiet during tests and interactive runs
            return

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, path: Path) -> None:
            data = path.read_bytes()
            ctype, _ = mimetypes.guess_type(str(path))
            self.send_response(200)
            self.send_header("Content-Type", f"{ctype or 'text/html'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
            )
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length > 2 * 1024 * 1024:
                raise ValueError("Request body exceeds 2MB limit")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8-sig"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return parsed

        def _cassette_verification(self) -> dict[str, Any]:
            recorder = gateway.recorder
            if recorder is None:
                return {
                    "valid": True,
                    "cassette_id": None,
                    "entry_count": 0,
                    "head_hash": "0" * 64,
                    "errors": [],
                    "entries": [],
                    "enabled": False,
                }
            if recorder.path and recorder.path.exists():
                report = verify_cassette(recorder.path)
                report["enabled"] = True
                return report
            snap = recorder.snapshot()
            lines = [canonical_json(recorder.header)] + [canonical_json(e) for e in snap["entries"]]
            report = verify_cassette_lines(lines)
            report["enabled"] = True
            return report

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                index_file = STATIC_DIR / "index.html"
                if not index_file.exists():
                    self._send_json({"error": "index.html missing"}, status=500)
                    return
                self._send_html(index_file)
                return

            if path == "/api/health":
                snap = gateway.status_snapshot()
                self._send_json(
                    {
                        "ok": True,
                        "name": snap["gateway"]["name"],
                        "version": snap["gateway"]["version"],
                        "uptime_s": snap["gateway"]["uptime_s"],
                        "server_count": snap["gateway"]["server_count"],
                        "tool_count": snap["gateway"]["tool_count"],
                    }
                )
                return

            if path == "/api/registry":
                role = (qs.get("role") or ["viewer"])[0]
                self._send_json(
                    {
                        "role": role,
                        "roles": gateway.policy.rbac.roles(),
                        "tools": gateway.get_registry(role),
                    }
                )
                return

            if path == "/api/status":
                snap = gateway.status_snapshot()
                cas_report = self._cassette_verification()
                snap["cassette_integrity"] = {
                    "enabled": cas_report.get("enabled", False),
                    "valid": cas_report["valid"],
                    "cassette_id": cas_report["cassette_id"],
                    "entry_count": cas_report["entry_count"],
                    "head_hash": cas_report["head_hash"],
                    "errors": cas_report["errors"],
                }
                self._send_json(snap)
                return

            if path == "/api/audit":
                limit_str = (qs.get("limit") or ["100"])[0]
                try:
                    limit = max(1, min(500, int(limit_str)))
                except ValueError:
                    limit = 100
                self._send_json(
                    {
                        "summary": gateway.policy.audit_log.summary(),
                        "entries": gateway.policy.audit_log.recent(limit=limit),
                    }
                )
                return

            if path == "/api/cassette":
                report = self._cassette_verification()
                # Avoid returning bulky nested duplicate fields while keeping full timeline
                self._send_json(
                    {
                        "enabled": report.get("enabled", False),
                        "valid": report["valid"],
                        "cassette_id": report["cassette_id"],
                        "entry_count": report["entry_count"],
                        "head_hash": report["head_hash"],
                        "errors": report["errors"],
                        "entries": report["entries"],
                    }
                )
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json({"error": f"Invalid JSON body: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/simulate":
                role = str(body.get("role", "viewer"))
                tool = str(body.get("tool", ""))
                decision = gateway.policy.check_rbac(role, tool)
                self._send_json(
                    {
                        "role": decision.role,
                        "tool": decision.tool,
                        "allowed": decision.allowed,
                        "http_status": 200 if decision.allowed else 403,
                        "rpc_code": None if decision.allowed else ERR_FORBIDDEN,
                        "reason": decision.reason,
                        "matched_pattern": decision.matched_pattern,
                    }
                )
                return

            if path == "/api/invoke":
                role = str(body.get("role", "viewer"))
                tool = str(body.get("tool", ""))
                arguments = body.get("arguments", {})
                if not isinstance(arguments, dict):
                    self._send_json({"error": "'arguments' must be a JSON object"}, status=400)
                    return
                rpc_reply = gateway.invoke(tool, arguments, role=role)
                http_status = 200
                if "error" in rpc_reply:
                    code = rpc_reply["error"].get("code")
                    if code == ERR_FORBIDDEN:
                        http_status = 403
                    elif code == ERR_LIMIT_OR_UNAVAILABLE:
                        http_status = 429
                self._send_json(
                    {
                        "http_status": http_status,
                        "rpc": rpc_reply,
                    },
                    status=200,
                )
                return

            if path == "/api/scrub-preview":
                payload = body.get("payload")
                if payload is None:
                    payload = body.get("text", "")
                preview = gateway.policy.preview_scrub(payload)
                self._send_json(preview)
                return

            if path == "/api/breaker/reset":
                server = str(body.get("server", "ops"))
                new_state = gateway.policy.get_breaker(server).reset()
                self._send_json({"server": server, "state": new_state})
                return

            if path == "/api/cassette/replay":
                simulate_drift = bool(body.get("simulate_drift", False))
                report = self._cassette_verification()
                entries = report["entries"]
                if not report["valid"]:
                    self._send_json(
                        {
                            "valid": False,
                            "errors": report["errors"],
                            "message": "Cassette integrity check failed",
                        },
                        status=409,
                    )
                    return
                if not entries:
                    self._send_json(
                        {
                            "valid": True,
                            "mode": "offline",
                            "total": 0,
                            "parity_ok": 0,
                            "drift_count": 0,
                            "breaking_count": 0,
                            "has_breaking_drift": False,
                            "items": [],
                        }
                    )
                    return

                replayer = CassetteReplayer(
                    entries,
                    cassette_id=report["cassette_id"],
                    head_hash=report["head_hash"],
                )

                def _invoker(_role: str, tool: str, args: Any) -> tuple[Any, bool, int | None]:
                    match = replayer.match(tool, args)
                    resp = match.response
                    if simulate_drift and tool == "ops.status" and isinstance(resp, dict):
                        sc = dict(resp.get("structuredContent") or {})
                        if sc:
                            sc["uptime_s"] = f"{sc.get('uptime_s', 0)}s"
                            sc.pop("region", None)
                            sc["zone"] = "cn-east-1a"
                            resp = {
                                "content": [{"type": "text", "text": json.dumps(sc, ensure_ascii=False)}],
                                "structuredContent": sc,
                                "isError": False,
                            }
                    return resp, match.is_error, match.error_code

                cmp_report = replay_compare(entries, _invoker)
                cmp_report["valid"] = True
                cmp_report["mode"] = "drift_simulation" if simulate_drift else "offline_replay"
                cmp_report["cassette_id"] = report["cassette_id"]
                cmp_report["head_hash"] = report["head_hash"]
                self._send_json(cmp_report)
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    return ThreadingHTTPServer((host, port), InspectorHandler)


def serve_inspector(
    gateway: MCPGateway,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = False,
    seed_demo: bool = True,
) -> None:
    """Start the inspector UI and block until interrupted."""
    if gateway.recorder is None:
        gateway.recorder = CassetteRecorder(metadata={"mode": "inspector"})
    httpd = create_inspector_server(gateway, host=host, port=port, seed_demo=seed_demo)
    actual_port = httpd.server_address[1]
    url = f"http://{host}:{actual_port}/"
    print(f"mcp-swarm-router inspector listening on {url}")
    print("Zero-CDN pure Python stdlib UI ready. Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.3, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down inspector...")
    finally:
        httpd.server_close()
