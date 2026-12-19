"""JSON-RPC 2.0 & MCP protocol helpers, BOM-safe framing, and W3C traceparent."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

JSONRPC_VERSION = "2.0"
MCP_PROTOCOL_VERSION = "2024-11-05"

# Standard JSON-RPC 2.0 error codes
ERR_PARSE_ERROR = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL_ERROR = -32603

# Gateway custom server error codes
ERR_LIMIT_OR_UNAVAILABLE = -32001  # Rate limit, circuit breaker OPEN, or timeout
ERR_FORBIDDEN = -32003  # RBAC policy denial

_TRACEPARENT_RE = re.compile(
    r"^00-(?!0{32})([0-9a-f]{32})-(?!0{16})([0-9a-f]{16})-([0-9a-f]{2})$"
)


class ProtocolError(Exception):
    """Structured JSON-RPC 2.0 protocol error."""

    def __init__(
        self,
        code: int,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            payload["data"] = self.data
        return payload


def strip_bom(text: str) -> str:
    """Strip one or more leading UTF-8 BOM (U+FEFF) markers safely."""
    return text.lstrip("\ufeff")


def canonical_json(obj: Any) -> str:
    """Produce deterministic canonical JSON suitable for hashing and diffs."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse_jsonrpc_line(raw: str | bytes) -> tuple[dict[str, Any], bool]:
    """Decode and validate a single JSON-RPC 2.0 line.

    Returns ``(message_dict, had_bom)``.
    Raises ``ProtocolError`` with ``-32700`` (parse) or ``-32600`` (invalid request).
    """
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError(ERR_PARSE_ERROR, f"Invalid UTF-8 payload: {exc}") from exc
    else:
        text = raw

    had_bom = text.startswith("\ufeff")
    cleaned = strip_bom(text).strip()
    if not cleaned:
        raise ProtocolError(ERR_PARSE_ERROR, "Empty JSON-RPC message")

    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ProtocolError(ERR_PARSE_ERROR, f"Parse error: {exc.msg}") from exc

    if not isinstance(data, dict):
        raise ProtocolError(ERR_INVALID_REQUEST, "JSON-RPC request must be an object")
    if data.get("jsonrpc") != JSONRPC_VERSION:
        raise ProtocolError(ERR_INVALID_REQUEST, "Field 'jsonrpc' must equal '2.0'")
    method = data.get("method")
    if not isinstance(method, str) or not method:
        raise ProtocolError(ERR_INVALID_REQUEST, "Field 'method' must be a non-empty string")
    if "params" in data and not isinstance(data["params"], (dict, list)):
        raise ProtocolError(ERR_INVALID_REQUEST, "Field 'params' must be an object or array")
    if "id" in data and data["id"] is not None and not isinstance(data["id"], (str, int)):
        raise ProtocolError(ERR_INVALID_REQUEST, "Field 'id' must be a string, integer, or null")
    return data, had_bom


def make_result(msg_id: Any, result: Any) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 success response envelope."""
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": msg_id,
        "result": result,
    }


def make_error(
    msg_id: Any,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 error response envelope."""
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": msg_id,
        "error": err,
    }


def encode_jsonrpc(message: dict[str, Any]) -> str:
    """Serialize a JSON-RPC message as a single newline-delimited UTF-8 line."""
    return json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n"


def generate_traceparent(sampled: bool = True) -> str:
    """Generate a valid W3C Trace Context ``traceparent`` header value."""
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    flags = "01" if sampled else "00"
    return f"00-{trace_id}-{span_id}-{flags}"


def is_valid_traceparent(value: str | None) -> bool:
    """Return True if ``value`` conforms to W3C traceparent version 00."""
    return isinstance(value, str) and bool(_TRACEPARENT_RE.match(value))


def propagate_traceparent(incoming: str | None) -> str:
    """Preserve incoming trace_id with a fresh child span_id, or mint a new trace."""
    if isinstance(incoming, str):
        match = _TRACEPARENT_RE.match(incoming.strip())
        if match:
            trace_id, _parent_span, flags = match.groups()
            child_span = secrets.token_hex(8)
            return f"00-{trace_id}-{child_span}-{flags}"
    return generate_traceparent()


def extract_trace_id(traceparent: str) -> str:
    """Extract the 32-hex trace_id from a valid traceparent string."""
    match = _TRACEPARENT_RE.match(traceparent.strip())
    if not match:
        return ""
    return match.group(1)


def extract_text_from_result(result: Any) -> str:
    """Extract textual content from an MCP tool result for inspection/matching."""
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            parts = [
                item.get("text", "")
                for item in content
                if isinstance(item, dict) and item.get("type") == "text"
            ]
            if parts:
                return "\n".join(parts)
        if "structuredContent" in result:
            return canonical_json(result["structuredContent"])
    return canonical_json(result)
