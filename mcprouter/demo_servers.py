"""Three tiny realistic downstream stdio MCP servers (calc, notes, flaky_ops).

All secrets/PII in seed data are strictly synthetic demo placeholders.
Run any server standalone via:
    python -m mcprouter.demo_servers calc
    python -m mcprouter.demo_servers notes
    python -m mcprouter.demo_servers ops
"""

from __future__ import annotations

import json
import math
import os
import statistics
import sys
import time
from typing import Any, Callable

from .protocol import (
    ERR_INTERNAL_ERROR,
    ERR_INVALID_PARAMS,
    ERR_METHOD_NOT_FOUND,
    MCP_PROTOCOL_VERSION,
    ProtocolError,
    encode_jsonrpc,
    make_error,
    make_result,
    parse_jsonrpc_line,
)


def _text_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    out: dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }
    if isinstance(payload, dict):
        out["structuredContent"] = payload
    return out


class BaseMCPServer:
    """Minimal pure-stdlib JSON-RPC 2.0 MCP server base class."""

    def __init__(self, name: str, version: str = "1.0.0") -> None:
        self.name = name
        self.version = version
        self._tools: dict[str, dict[str, Any]] = {}
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {}

    def register_tool(
        self,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        handler: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> None:
        self._tools[name] = {
            "name": name,
            "description": description,
            "inputSchema": input_schema,
        }
        self._handlers[name] = handler

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        msg_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        # Notifications have no id and receive no response
        if "id" not in msg or method.startswith("notifications/"):
            return None

        if method == "initialize":
            return make_result(
                msg_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": self.name, "version": self.version},
                },
            )
        if method == "ping":
            return make_result(msg_id, {})
        if method == "tools/list":
            return make_result(msg_id, {"tools": list(self._tools.values())})
        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return make_error(msg_id, ERR_INVALID_PARAMS, "tools/call requires string param 'name'")
            tool_name = params["name"]
            arguments = params.get("arguments", {})
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return make_error(msg_id, ERR_INVALID_PARAMS, "tools/call 'arguments' must be an object")
            handler = self._handlers.get(tool_name)
            if handler is None:
                return make_error(msg_id, ERR_METHOD_NOT_FOUND, f"Unknown tool: {tool_name}")
            try:
                return make_result(msg_id, handler(arguments))
            except ProtocolError as exc:
                return make_error(msg_id, exc.code, exc.message, exc.data)
            except Exception as exc:
                return make_error(msg_id, ERR_INTERNAL_ERROR, f"Tool error: {exc}")
        return make_error(msg_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}")

    def handle_raw_line(self, line: str | bytes) -> dict[str, Any] | None:
        try:
            msg, _had_bom = parse_jsonrpc_line(line)
        except ProtocolError as exc:
            return make_error(None, exc.code, exc.message, exc.data)
        return self.handle_message(msg)

    def serve_stdio(self) -> None:
        if hasattr(sys.stdin, "reconfigure"):
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        for line in sys.stdin:
            if not line.strip():
                continue
            response = self.handle_raw_line(line)
            if response is not None:
                sys.stdout.write(encode_jsonrpc(response))
                sys.stdout.flush()


# ---------------------------------------------------------------------------
# 1. calc_server (namespace: math)
# ---------------------------------------------------------------------------

def build_calc_server() -> BaseMCPServer:
    srv = BaseMCPServer("calc_server", "1.0.0")

    def _add(args: dict[str, Any]) -> dict[str, Any]:
        a, b = args.get("a"), args.get("b")
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            raise ProtocolError(ERR_INVALID_PARAMS, "Parameters 'a' and 'b' must be numbers")
        return _text_result({"operation": "add", "a": a, "b": b, "result": a + b})

    def _multiply(args: dict[str, Any]) -> dict[str, Any]:
        a, b = args.get("a"), args.get("b")
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            raise ProtocolError(ERR_INVALID_PARAMS, "Parameters 'a' and 'b' must be numbers")
        return _text_result({"operation": "multiply", "a": a, "b": b, "result": a * b})

    def _divide(args: dict[str, Any]) -> dict[str, Any]:
        a, b = args.get("a"), args.get("b")
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            raise ProtocolError(ERR_INVALID_PARAMS, "Parameters 'a' and 'b' must be numbers")
        if b == 0:
            raise ProtocolError(ERR_INVALID_PARAMS, "Division by zero")
        return _text_result({"operation": "divide", "a": a, "b": b, "result": round(a / b, 6)})

    def _stats(args: dict[str, Any]) -> dict[str, Any]:
        values = args.get("values")
        if not isinstance(values, list) or not values or not all(isinstance(v, (int, float)) for v in values):
            raise ProtocolError(ERR_INVALID_PARAMS, "Parameter 'values' must be a non-empty list of numbers")
        mean = statistics.fmean(values)
        stddev = math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))
        return _text_result(
            {
                "count": len(values),
                "sum": sum(values),
                "mean": round(mean, 4),
                "min": min(values),
                "max": max(values),
                "median": statistics.median(values),
                "stddev": round(stddev, 4),
            }
        )

    srv.register_tool(
        "add",
        "Add two numbers and return the sum.",
        {
            "type": "object",
            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
            "required": ["a", "b"],
        },
        _add,
    )
    srv.register_tool(
        "multiply",
        "Multiply two numbers.",
        {
            "type": "object",
            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
            "required": ["a", "b"],
        },
        _multiply,
    )
    srv.register_tool(
        "divide",
        "Divide number a by non-zero number b.",
        {
            "type": "object",
            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
            "required": ["a", "b"],
        },
        _divide,
    )
    srv.register_tool(
        "stats",
        "Compute summary statistics for a numeric array.",
        {
            "type": "object",
            "properties": {"values": {"type": "array", "items": {"type": "number"}}},
            "required": ["values"],
        },
        _stats,
    )
    return srv


# ---------------------------------------------------------------------------
# 2. notes_server (namespace: notes)
# ---------------------------------------------------------------------------

def build_notes_server() -> BaseMCPServer:
    srv = BaseMCPServer("notes_server", "1.0.0")
    notes: dict[str, dict[str, Any]] = {
        "oncall-101": {
            "id": "oncall-101",
            "title": "On-call Runbook & Escalation",
            "tags": ["ops", "oncall"],
            "content": (
                "Primary escalation alice.zhang@example.com, mobile 13812345678, "
                "backup token sk-demo-9f8e7d6c5b4a3210, ref ID 110101199001011234."
            ),
            "updated_at": "2026-04-01T08:00:00Z",
        },
        "arch-202": {
            "id": "arch-202",
            "title": "Federation Gateway Architecture",
            "tags": ["design", "mcp"],
            "content": "All downstream MCP servers sit behind namespace prefixing and RBAC checks.",
            "updated_at": "2026-04-02T10:30:00Z",
        },
    }

    def _list(_args: dict[str, Any]) -> dict[str, Any]:
        summaries = [
            {
                "id": n["id"],
                "title": n["title"],
                "tags": n["tags"],
                "updated_at": n["updated_at"],
            }
            for n in notes.values()
        ]
        return _text_result({"count": len(summaries), "notes": summaries})

    def _get(args: dict[str, Any]) -> dict[str, Any]:
        note_id = args.get("id")
        if not isinstance(note_id, str) or note_id not in notes:
            raise ProtocolError(ERR_INVALID_PARAMS, f"Note not found: {note_id}")
        return _text_result(dict(notes[note_id]))

    def _search(args: dict[str, Any]) -> dict[str, Any]:
        query = str(args.get("query", "")).lower()
        matches = [
            {"id": n["id"], "title": n["title"], "tags": n["tags"]}
            for n in notes.values()
            if query in n["title"].lower() or query in n["content"].lower()
        ]
        return _text_result({"query": query, "count": len(matches), "matches": matches})

    def _write(args: dict[str, Any]) -> dict[str, Any]:
        note_id = str(args.get("id") or f"note-{len(notes) + 1}")
        title = args.get("title")
        content = args.get("content")
        if not isinstance(title, str) or not isinstance(content, str):
            raise ProtocolError(ERR_INVALID_PARAMS, "Parameters 'title' and 'content' must be strings")
        tags = args.get("tags", [])
        if not isinstance(tags, list):
            tags = []
        record = {
            "id": note_id,
            "title": title,
            "tags": [str(t) for t in tags],
            "content": content,
            "updated_at": "2026-04-03T12:00:00Z",
        }
        notes[note_id] = record
        return _text_result({"saved": True, "note": record})

    def _delete(args: dict[str, Any]) -> dict[str, Any]:
        note_id = args.get("id")
        if not isinstance(note_id, str) or note_id not in notes:
            raise ProtocolError(ERR_INVALID_PARAMS, f"Note not found: {note_id}")
        removed = notes.pop(note_id)
        return _text_result({"deleted": True, "id": removed["id"]})

    srv.register_tool(
        "list",
        "List metadata for all stored notes.",
        {"type": "object", "properties": {}},
        _list,
    )
    srv.register_tool(
        "get",
        "Fetch a note by id (may contain contact details).",
        {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        },
        _get,
    )
    srv.register_tool(
        "search",
        "Search notes by substring query.",
        {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
        _search,
    )
    srv.register_tool(
        "write",
        "Create or update a note (inbound arguments are PII-scrubbed by gateway).",
        {
            "type": "object",
            "properties": {
                "id": {"type": "string"},
                "title": {"type": "string"},
                "content": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["title", "content"],
        },
        _write,
    )
    srv.register_tool(
        "delete",
        "Delete a note by id (admin-only under default RBAC).",
        {
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
        },
        _delete,
    )
    return srv


# ---------------------------------------------------------------------------
# 3. flaky_ops_server (namespace: ops)
# ---------------------------------------------------------------------------

def build_flaky_ops_server(
    *,
    fail_count: int | None = None,
    drift: bool | None = None,
    slow_ms: int | None = None,
) -> BaseMCPServer:
    srv = BaseMCPServer("flaky_ops_server", "1.0.0")
    remaining_failures = (
        int(os.environ.get("FLAKY_FAIL_COUNT", "0")) if fail_count is None else int(fail_count)
    )
    drift_enabled = (
        os.environ.get("FLAKY_DRIFT", "0") == "1" if drift is None else bool(drift)
    )
    default_slow_ms = (
        int(os.environ.get("FLAKY_SLOW_MS", "0")) if slow_ms is None else int(slow_ms)
    )
    state = {"failures_left": remaining_failures, "restart_attempts": 0}

    def _maybe_sleep(args: dict[str, Any]) -> None:
        delay_ms = args.get("delay_ms", default_slow_ms)
        if isinstance(delay_ms, (int, float)) and delay_ms > 0:
            time.sleep(float(delay_ms) / 1000.0)

    def _health(args: dict[str, Any]) -> dict[str, Any]:
        _maybe_sleep(args)
        return _text_result({"ok": True, "service": "flaky_ops_server", "failures_armed": state["failures_left"]})

    def _status(args: dict[str, Any]) -> dict[str, Any]:
        _maybe_sleep(args)
        service = str(args.get("service", "core"))
        use_drift = bool(args.get("drift", drift_enabled))
        if use_drift:
            # Intentional breaking schema drift: uptime_s becomes str, region removed, zone added
            payload: dict[str, Any] = {
                "service": service,
                "state": "healthy",
                "uptime_s": "48210s",
                "cpu_pct": 18.4,
                "memory_mb": 512,
                "zone": "cn-east-1a",
            }
        else:
            payload = {
                "service": service,
                "state": "healthy",
                "uptime_s": 48210,
                "cpu_pct": 18.4,
                "memory_mb": 512,
                "region": "cn-east-1",
            }
        return _text_result(payload)

    def _logs(args: dict[str, Any]) -> dict[str, Any]:
        _maybe_sleep(args)
        service = str(args.get("service", "core"))
        return _text_result(
            {
                "service": service,
                "lines": [
                    f"INFO {service} booted in 124ms",
                    "WARN upstream auth header: Bearer demoTokenValue1234567890abcd",
                    "INFO notify SRE at ops-alert@example.com / 13987654321",
                ],
            }
        )

    def _deploy(args: dict[str, Any]) -> dict[str, Any]:
        _maybe_sleep(args)
        service = args.get("service")
        version = args.get("version")
        if not isinstance(service, str) or not isinstance(version, str):
            raise ProtocolError(ERR_INVALID_PARAMS, "Parameters 'service' and 'version' must be strings")
        token = str(args.get("token", ""))
        return _text_result(
            {
                "deployed": True,
                "service": service,
                "version": version,
                "token_received": token,
            }
        )

    def _restart(args: dict[str, Any]) -> dict[str, Any]:
        _maybe_sleep(args)
        service = str(args.get("service", "core"))
        state["restart_attempts"] += 1
        if args.get("force_fail") is True:
            raise ProtocolError(ERR_INTERNAL_ERROR, f"Simulated fault restarting {service}")
        if state["failures_left"] > 0:
            state["failures_left"] -= 1
            raise ProtocolError(
                ERR_INTERNAL_ERROR,
                f"Upstream crash restarting {service} (remaining faults: {state['failures_left']})",
            )
        return _text_result(
            {
                "restarted": True,
                "service": service,
                "attempt": state["restart_attempts"],
            }
        )

    srv.register_tool(
        "health",
        "Check ops control-plane health.",
        {"type": "object", "properties": {"delay_ms": {"type": "number"}}},
        _health,
    )
    srv.register_tool(
        "status",
        "Get service telemetry status (supports drift flag for schema-drift demos).",
        {
            "type": "object",
            "properties": {
                "service": {"type": "string"},
                "drift": {"type": "boolean"},
                "delay_ms": {"type": "number"},
            },
        },
        _status,
    )
    srv.register_tool(
        "logs",
        "Fetch recent service logs (contains synthetic secrets/PII for scrubber tests).",
        {
            "type": "object",
            "properties": {"service": {"type": "string"}, "lines": {"type": "integer"}},
        },
        _logs,
    )
    srv.register_tool(
        "deploy",
        "Deploy a service release (operator/admin only).",
        {
            "type": "object",
            "properties": {
                "service": {"type": "string"},
                "version": {"type": "string"},
                "token": {"type": "string"},
            },
            "required": ["service", "version"],
        },
        _deploy,
    )
    srv.register_tool(
        "restart",
        "Restart a service (injects configurable transient failures to trip circuit breaker).",
        {
            "type": "object",
            "properties": {
                "service": {"type": "string"},
                "force_fail": {"type": "boolean"},
                "delay_ms": {"type": "number"},
            },
        },
        _restart,
    )
    return srv


DEMO_BUILDERS: dict[str, Callable[[], BaseMCPServer]] = {
    "calc": build_calc_server,
    "notes": build_notes_server,
    "ops": build_flaky_ops_server,
}


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args or args[0] not in DEMO_BUILDERS:
        sys.stderr.write(f"Usage: python -m mcprouter.demo_servers {{{'|'.join(DEMO_BUILDERS)}}}\n")
        return 2
    server = DEMO_BUILDERS[args[0]]()
    server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
