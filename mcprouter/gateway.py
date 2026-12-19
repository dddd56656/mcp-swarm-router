"""Multi-server MCP JSON-RPC 2.0 federation gateway over stdio subprocesses & in-process servers."""

from __future__ import annotations

import collections
import dataclasses
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, TextIO

from .cassette import CassetteRecorder, CassetteReplayer
from .demo_servers import build_calc_server, build_flaky_ops_server, build_notes_server
from .policy import (
    CircuitBreaker,
    PolicyEngine,
    RedactionFinding,
    TokenBucket,
)
from .protocol import (
    ERR_FORBIDDEN,
    ERR_INTERNAL_ERROR,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_LIMIT_OR_UNAVAILABLE,
    ERR_METHOD_NOT_FOUND,
    JSONRPC_VERSION,
    MCP_PROTOCOL_VERSION,
    ProtocolError,
    encode_jsonrpc,
    make_error,
    make_result,
    parse_jsonrpc_line,
)

NAMESPACE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


class NamespaceCollisionError(ValueError):
    """Raised when two downstream servers register the same namespace."""


class ToolCollisionError(ValueError):
    """Raised when two downstream tools collide on the same namespaced name."""


class DownstreamRPCError(RuntimeError):
    """Raised when a downstream MCP server returns a JSON-RPC error object."""

    def __init__(self, code: int, message: str, data: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class DownstreamTransport:
    """Abstract interface for downstream MCP servers."""

    kind: str = "abstract"

    def start(self) -> None:
        raise NotImplementedError

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 5.0,
    ) -> Any:
        raise NotImplementedError

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    def diagnostics(self) -> dict[str, Any]:
        return {"kind": self.kind}


class StdioSubprocessTransport(DownstreamTransport):
    """Thread-safe stdio subprocess MCP transport with non-blocking timeout enforcement."""

    kind = "stdio-subprocess"

    def __init__(
        self,
        command: list[str],
        *,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> None:
        self.command = list(command)
        self.env = env
        self.cwd = cwd
        self._proc: subprocess.Popen[str] | None = None
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, queue.Queue[dict[str, Any] | None]] = {}
        self._next_id = 0
        self._stderr_lines: collections.deque[str] = collections.deque(maxlen=200)
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._started = False
        self._closed = False

    def start(self) -> None:
        if self._started:
            return
        full_env = os.environ.copy()
        if self.env:
            full_env.update({str(k): str(v) for k, v in self.env.items()})
        full_env.setdefault("PYTHONUNBUFFERED", "1")
        full_env.setdefault("PYTHONIOENCODING", "utf-8")

        self._proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=full_env,
            cwd=self.cwd,
        )
        self._started = True
        self._closed = False
        self._stdout_thread = threading.Thread(
            target=self._read_stdout_loop,
            name=f"mcp-stdout-{self._proc.pid}",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._read_stderr_loop,
            name=f"mcp-stderr-{self._proc.pid}",
            daemon=True,
        )
        self._stdout_thread.start()
        self._stderr_thread.start()

    def _read_stdout_loop(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                cleaned = line.lstrip("\ufeff").strip()
                if not cleaned:
                    continue
                try:
                    msg = json.loads(cleaned)
                except json.JSONDecodeError:
                    self._stderr_lines.append(f"[malformed stdout] {cleaned[:120]}")
                    continue
                msg_id = msg.get("id")
                if isinstance(msg_id, int):
                    with self._pending_lock:
                        waiter = self._pending.pop(msg_id, None)
                    if waiter is not None:
                        waiter.put(msg)
        finally:
            with self._pending_lock:
                waiters = list(self._pending.values())
                self._pending.clear()
            for waiter in waiters:
                waiter.put(None)

    def _read_stderr_loop(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        for line in self._proc.stderr:
            stripped = line.rstrip()
            if stripped:
                self._stderr_lines.append(stripped)

    def _send(self, payload: dict[str, Any]) -> None:
        if not self._proc or not self._proc.stdin or self._closed:
            raise RuntimeError("Downstream subprocess transport is not running")
        encoded = encode_jsonrpc(payload)
        with self._write_lock:
            self._proc.stdin.write(encoded)
            self._proc.stdin.flush()

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 5.0,
    ) -> Any:
        if not self._started:
            self.start()
        if self._proc is None or self._proc.poll() is not None:
            raise RuntimeError("Downstream subprocess has exited")

        with self._pending_lock:
            self._next_id += 1
            req_id = self._next_id
            waiter: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=1)
            self._pending[req_id] = waiter

        msg: dict[str, Any] = {
            "jsonrpc": JSONRPC_VERSION,
            "id": req_id,
            "method": method,
        }
        if params is not None:
            msg["params"] = params

        try:
            self._send(msg)
        except Exception:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise

        try:
            reply = waiter.get(timeout=timeout_s)
        except queue.Empty as exc:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise TimeoutError(f"Downstream request '{method}' timed out after {timeout_s:.2f}s") from exc

        if reply is None:
            raise RuntimeError(f"Downstream subprocess closed while awaiting '{method}'")
        if "error" in reply:
            err = reply["error"]
            raise DownstreamRPCError(
                int(err.get("code", ERR_INTERNAL_ERROR)),
                str(err.get("message", "Downstream RPC error")),
                err.get("data"),
            )
        return reply.get("result")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        if not self._started or self._closed:
            return
        msg: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "method": method}
        if params is not None:
            msg["params"] = params
        try:
            self._send(msg)
        except (BrokenPipeError, OSError):
            pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            try:
                proc.wait(timeout=0.5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=1.0)
        for stream in (proc.stdout, proc.stderr):
            if stream and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
        if self._stdout_thread and self._stdout_thread.is_alive():
            self._stdout_thread.join(timeout=0.5)
        if self._stderr_thread and self._stderr_thread.is_alive():
            self._stderr_thread.join(timeout=0.5)

    def diagnostics(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "command": self.command,
            "pid": self._proc.pid if self._proc else None,
            "alive": self._proc is not None and self._proc.poll() is None,
            "stderr_tail": list(self._stderr_lines)[-10:],
        }


class InProcessTransport(DownstreamTransport):
    """Lightweight in-process MCP transport wrapping a ``BaseMCPServer`` or handler."""

    kind = "in-process"

    def __init__(self, handler: Callable[[str], dict[str, Any] | None], name: str = "inproc") -> None:
        self._handler = handler
        self.name = name
        self._next_id = 0
        self._lock = threading.Lock()
        self._closed = False

    def start(self) -> None:
        self._closed = False

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 5.0,
    ) -> Any:
        if self._closed:
            raise RuntimeError("In-process transport is closed")
        with self._lock:
            self._next_id += 1
            req_id = self._next_id
        msg: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        reply = self._handler(encode_jsonrpc(msg))
        if reply is None:
            raise RuntimeError(f"In-process server '{self.name}' returned no response for {method}")
        if "error" in reply:
            err = reply["error"]
            raise DownstreamRPCError(
                int(err.get("code", ERR_INTERNAL_ERROR)),
                str(err.get("message", "Downstream RPC error")),
                err.get("data"),
            )
        return reply.get("result")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        if self._closed:
            return
        msg: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "method": method}
        if params is not None:
            msg["params"] = params
        self._handler(encode_jsonrpc(msg))

    def close(self) -> None:
        self._closed = True

    def diagnostics(self) -> dict[str, Any]:
        return {"kind": self.kind, "name": self.name, "alive": not self._closed}


@dataclasses.dataclass
class RegisteredServer:
    namespace: str
    transport: DownstreamTransport
    timeout_s: float = 5.0
    server_info: dict[str, Any] = dataclasses.field(default_factory=dict)
    tools: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    connected: bool = False


@dataclasses.dataclass
class FederatedTool:
    namespaced_name: str
    namespace: str
    downstream_name: str
    description: str
    input_schema: dict[str, Any]


class MCPGateway:
    """Unified multi-server MCP JSON-RPC 2.0 gateway with RBAC, scrubbing, breaker & cassettes."""

    def __init__(
        self,
        *,
        policy: PolicyEngine | None = None,
        recorder: CassetteRecorder | None = None,
        replayer: CassetteReplayer | None = None,
        server_name: str = "mcp-swarm-router",
        server_version: str = "0.1.0",
    ) -> None:
        self.policy = policy or PolicyEngine()
        self.recorder = recorder
        self.replayer = replayer
        self.server_name = server_name
        self.server_version = server_version
        self._servers: dict[str, RegisteredServer] = {}
        self._tools: dict[str, FederatedTool] = {}
        self._lock = threading.RLock()
        self.started_at = time.time()

    def __enter__(self) -> "MCPGateway":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def register_server(
        self,
        namespace: str,
        transport: DownstreamTransport,
        *,
        timeout_s: float = 5.0,
        rate_limit: TokenBucket | None = None,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> None:
        if not NAMESPACE_RE.match(namespace):
            raise ValueError(f"Invalid namespace '{namespace}': must match {NAMESPACE_RE.pattern}")
        with self._lock:
            if namespace in self._servers:
                raise NamespaceCollisionError(f"Namespace collision: '{namespace}' already registered")
            self._servers[namespace] = RegisteredServer(
                namespace=namespace,
                transport=transport,
                timeout_s=timeout_s,
            )
            self.policy.configure_server(
                namespace,
                rate_limit=rate_limit,
                circuit_breaker=circuit_breaker,
            )

    def _register_tool_locked(self, namespace: str, raw_tool: dict[str, Any]) -> None:
        downstream_name = str(raw_tool.get("name", ""))
        if not downstream_name:
            raise ValueError(f"Server '{namespace}' advertised a tool without a name")
        full_name = f"{namespace}.{downstream_name}"
        if full_name in self._tools:
            raise ToolCollisionError(f"Tool collision detected: '{full_name}' already registered")
        self._tools[full_name] = FederatedTool(
            namespaced_name=full_name,
            namespace=namespace,
            downstream_name=downstream_name,
            description=str(raw_tool.get("description", "")),
            input_schema=raw_tool.get("inputSchema") or {"type": "object", "properties": {}},
        )

    def connect_all(self) -> dict[str, Any]:
        """Connect to all registered downstream servers, initialize, and federate tools."""
        summary: dict[str, Any] = {}
        with self._lock:
            servers = list(self._servers.values())
        for srv in servers:
            srv.transport.start()
            init_res = srv.transport.request(
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": self.server_name, "version": self.server_version},
                },
                timeout_s=srv.timeout_s,
            )
            srv.transport.notify("notifications/initialized")
            list_res = srv.transport.request("tools/list", {}, timeout_s=srv.timeout_s)
            raw_tools = list_res.get("tools", []) if isinstance(list_res, dict) else []

            with self._lock:
                srv.server_info = (init_res or {}).get("serverInfo", {})
                srv.tools = raw_tools
                # Remove prior tools for this namespace on reconnect
                for key in [k for k, t in self._tools.items() if t.namespace == srv.namespace]:
                    del self._tools[key]
                for tool in raw_tools:
                    self._register_tool_locked(srv.namespace, tool)
                srv.connected = True

            summary[srv.namespace] = {
                "kind": srv.transport.kind,
                "server_info": srv.server_info,
                "tool_count": len(raw_tools),
            }
        return summary

    def load_replay_tools(self, replayer: CassetteReplayer) -> None:
        """Populate virtual federated tool entries from a cassette for offline replay."""
        self.replayer = replayer
        with self._lock:
            for entry in replayer.entries:
                full_name = entry["tool"]
                if full_name in self._tools:
                    continue
                if "." in full_name:
                    namespace, downstream = full_name.split(".", 1)
                else:
                    namespace, downstream = entry.get("server", "replay"), full_name
                self._tools[full_name] = FederatedTool(
                    namespaced_name=full_name,
                    namespace=namespace,
                    downstream_name=downstream,
                    description=f"Replayed tool from cassette {replayer.cassette_id}",
                    input_schema={"type": "object", "properties": {}},
                )

    def close(self) -> None:
        with self._lock:
            servers = list(self._servers.values())
        for srv in servers:
            srv.transport.close()
            srv.connected = False

    def get_registry(self, role: str = "admin") -> list[dict[str, Any]]:
        """Return all federated tools annotated with RBAC decision for ``role``."""
        with self._lock:
            tools = sorted(self._tools.values(), key=lambda t: t.namespaced_name)
        registry: list[dict[str, Any]] = []
        for tool in tools:
            decision = self.policy.check_rbac(role, tool.namespaced_name)
            registry.append(
                {
                    "name": tool.namespaced_name,
                    "namespace": tool.namespace,
                    "downstream_name": tool.downstream_name,
                    "description": tool.description,
                    "inputSchema": tool.input_schema,
                    "allowed": decision.allowed,
                    "reason": decision.reason,
                    "matched_pattern": decision.matched_pattern,
                }
            )
        return registry

    def status_snapshot(self) -> dict[str, Any]:
        """Structured health & telemetry snapshot for CLI and HTTP inspector."""
        with self._lock:
            servers = {
                ns: {
                    "namespace": ns,
                    "connected": srv.connected,
                    "server_info": srv.server_info,
                    "tool_count": len(srv.tools),
                    "timeout_s": srv.timeout_s,
                    "transport": srv.transport.diagnostics(),
                    "rate_limiter": self.policy.get_limiter(ns).snapshot(),
                    "circuit_breaker": self.policy.get_breaker(ns).snapshot(),
                }
                for ns, srv in sorted(self._servers.items())
            }
            tool_count = len(self._tools)
        return {
            "gateway": {
                "name": self.server_name,
                "version": self.server_version,
                "uptime_s": round(time.time() - self.started_at, 2),
                "server_count": len(servers),
                "tool_count": tool_count,
                "replay_mode": self.replayer is not None,
            },
            "servers": servers,
            "roles": self.policy.rbac.roles(),
            "audit": self.policy.audit_log.summary(),
            "cassette": self.recorder.snapshot() if self.recorder else None,
        }

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 Dispatch
    # ------------------------------------------------------------------

    def handle_raw_line(self, line: str | bytes, *, role: str = "admin") -> dict[str, Any] | None:
        try:
            msg, _had_bom = parse_jsonrpc_line(line)
        except ProtocolError as exc:
            return make_error(None, exc.code, exc.message, exc.data)
        return self.handle_message(msg, role=role)

    def handle_message(self, msg: dict[str, Any], *, role: str = "admin") -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != JSONRPC_VERSION:
            return make_error(msg.get("id") if isinstance(msg, dict) else None, ERR_INVALID_REQUEST, "Invalid JSON-RPC request")
        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return make_error(msg.get("id"), ERR_INVALID_REQUEST, "Missing or invalid method")

        if "id" not in msg or method.startswith("notifications/"):
            return None

        msg_id = msg.get("id")
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return make_error(msg_id, ERR_INVALID_PARAMS, "Parameters must be a JSON object")

        effective_role = str(params.get("_meta", {}).get("role", role)) if isinstance(params.get("_meta"), dict) else role

        if method == "initialize":
            return make_result(
                msg_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": self.server_name,
                        "version": self.server_version,
                    },
                },
            )
        if method == "ping":
            return make_result(msg_id, {})
        if method == "tools/list":
            include_denied = bool(params.get("includeDenied", False))
            items = self.get_registry(effective_role)
            if not include_denied:
                items = [i for i in items if i["allowed"]]
            public_tools = [
                {
                    "name": i["name"],
                    "description": i["description"],
                    "inputSchema": i["inputSchema"],
                    "_meta": {
                        "namespace": i["namespace"],
                        "allowed": i["allowed"],
                        "reason": i["reason"],
                    },
                }
                for i in items
            ]
            return make_result(msg_id, {"tools": public_tools})
        if method == "tools/call":
            return self._handle_tool_call(msg_id, params, default_role=effective_role)
        return make_error(msg_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method}")

    def _handle_tool_call(
        self,
        msg_id: Any,
        params: dict[str, Any],
        *,
        default_role: str,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        traceparent = self.policy.prepare_traceparent(meta.get("traceparent"))
        role = str(meta.get("role", default_role))

        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return make_error(
                msg_id,
                ERR_INVALID_PARAMS,
                "tools/call requires non-empty string param 'name'",
                {"traceparent": traceparent},
            )

        raw_args = params.get("arguments", {})
        if raw_args is None:
            raw_args = {}
        if not isinstance(raw_args, dict):
            return make_error(
                msg_id,
                ERR_INVALID_PARAMS,
                "tools/call param 'arguments' must be an object",
                {"traceparent": traceparent},
            )

        # Resolve tool from federated registry
        with self._lock:
            tool = self._tools.get(tool_name)
            srv = self._servers.get(tool.namespace) if tool else None

        if tool is None:
            # Scrub args before logging even on unknown tool!
            scrubbed_args, inbound_findings = self.policy.scrub_inbound(raw_args)
            self.policy.audit_log.record(
                traceparent=traceparent,
                role=role,
                server="unknown",
                tool=tool_name,
                decision="NOT_FOUND",
                scrubbed_args=scrubbed_args,
                findings=inbound_findings,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error_code=ERR_METHOD_NOT_FOUND,
                error_reason="tool_not_found",
            )
            return make_error(
                msg_id,
                ERR_METHOD_NOT_FOUND,
                f"Unknown federated tool: {tool_name}",
                {"traceparent": traceparent},
            )

        # Mandatory inbound scrubbing BEFORE RBAC audit / downstream / cassette!
        scrubbed_args, inbound_findings = self.policy.scrub_inbound(raw_args)

        # 1. RBAC allowlist / denylist
        decision = self.policy.check_rbac(role, tool.namespaced_name)
        if not decision.allowed:
            self.policy.audit_log.record(
                traceparent=traceparent,
                role=role,
                server=tool.namespace,
                tool=tool.namespaced_name,
                decision="DENY",
                scrubbed_args=scrubbed_args,
                findings=inbound_findings,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error_code=ERR_FORBIDDEN,
                error_reason=decision.reason,
            )
            return make_error(
                msg_id,
                ERR_FORBIDDEN,
                f"Permission denied for role '{role}' on tool '{tool.namespaced_name}'",
                {
                    "reason": decision.reason,
                    "matched_pattern": decision.matched_pattern,
                    "role": role,
                    "tool": tool.namespaced_name,
                    "traceparent": traceparent,
                },
            )

        # 2. Per-server Token-Bucket Rate Limiter
        limiter = self.policy.get_limiter(tool.namespace)
        allowed_rate, retry_after_ms, remaining = limiter.allow()
        if not allowed_rate:
            self.policy.audit_log.record(
                traceparent=traceparent,
                role=role,
                server=tool.namespace,
                tool=tool.namespaced_name,
                decision="RATE_LIMITED",
                scrubbed_args=scrubbed_args,
                findings=inbound_findings,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error_code=ERR_LIMIT_OR_UNAVAILABLE,
                error_reason="rate_limited",
            )
            return make_error(
                msg_id,
                ERR_LIMIT_OR_UNAVAILABLE,
                f"Rate limit exceeded for server '{tool.namespace}'",
                {
                    "reason": "rate_limited",
                    "server": tool.namespace,
                    "retry_after_ms": retry_after_ms,
                    "tokens_available": remaining,
                    "traceparent": traceparent,
                },
            )

        # 3. Replay path (offline deterministic CI replay!)
        if self.replayer is not None:
            try:
                match = self.replayer.match(tool.namespaced_name, scrubbed_args)
            except KeyError as exc:
                self.policy.audit_log.record(
                    traceparent=traceparent,
                    role=role,
                    server=tool.namespace,
                    tool=tool.namespaced_name,
                    decision="REPLAY_MISS",
                    scrubbed_args=scrubbed_args,
                    findings=inbound_findings,
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                    error_code=ERR_METHOD_NOT_FOUND,
                    error_reason="replay_miss",
                    replayed=True,
                )
                return make_error(
                    msg_id,
                    ERR_METHOD_NOT_FOUND,
                    str(exc),
                    {"reason": "replay_miss", "traceparent": traceparent},
                )
            scrubbed_result, outbound_findings = self.policy.scrub_outbound(match.response)
            all_findings = inbound_findings + outbound_findings
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            self.policy.audit_log.record(
                traceparent=traceparent,
                role=role,
                server=tool.namespace,
                tool=tool.namespaced_name,
                decision="ALLOW",
                scrubbed_args=scrubbed_args,
                scrubbed_result_preview=scrubbed_result,
                findings=all_findings,
                latency_ms=elapsed_ms,
                error_code=match.error_code,
                replayed=True,
            )
            if match.is_error and match.error_code is not None:
                return make_error(
                    msg_id,
                    match.error_code,
                    f"Replayed error from cassette seq={match.seq}",
                    {"replayed": True, "cassette_seq": match.seq, "traceparent": traceparent},
                )
            final_result = dict(scrubbed_result) if isinstance(scrubbed_result, dict) else {"value": scrubbed_result}
            final_result["_meta"] = {
                "traceparent": traceparent,
                "server": tool.namespace,
                "replayed": True,
                "cassette_seq": match.seq,
                "original_latency_ms": match.original_latency_ms,
                "latency_ms": round(elapsed_ms, 3),
                "schema_fingerprint": match.schema_fingerprint,
                "redaction_count": len(all_findings),
                "redactions": [f.to_dict() for f in all_findings],
            }
            return make_result(msg_id, final_result)

        # 4. Per-server Circuit Breaker
        breaker = self.policy.get_breaker(tool.namespace)
        allowed_cb, cb_state, cooldown_s = breaker.before_call()
        if not allowed_cb:
            self.policy.audit_log.record(
                traceparent=traceparent,
                role=role,
                server=tool.namespace,
                tool=tool.namespaced_name,
                decision="CIRCUIT_OPEN",
                scrubbed_args=scrubbed_args,
                findings=inbound_findings,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error_code=ERR_LIMIT_OR_UNAVAILABLE,
                error_reason="circuit_open",
            )
            return make_error(
                msg_id,
                ERR_LIMIT_OR_UNAVAILABLE,
                f"Circuit breaker OPEN for server '{tool.namespace}'",
                {
                    "reason": "circuit_open",
                    "server": tool.namespace,
                    "state": cb_state,
                    "cooldown_remaining_s": cooldown_s,
                    "traceparent": traceparent,
                },
            )

        if srv is None or not srv.connected:
            breaker.record_failure("server_disconnected")
            return make_error(
                msg_id,
                ERR_LIMIT_OR_UNAVAILABLE,
                f"Downstream server '{tool.namespace}' is disconnected",
                {"reason": "disconnected", "traceparent": traceparent},
            )

        # 5. Invoke downstream with scrubbed args + traceparent + timeout guard
        try:
            raw_result = srv.transport.request(
                "tools/call",
                {
                    "name": tool.downstream_name,
                    "arguments": scrubbed_args,
                    "_meta": {"traceparent": traceparent, "role": role},
                },
                timeout_s=srv.timeout_s,
            )
        except TimeoutError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            new_cb_state = breaker.record_failure(str(exc))
            self.policy.audit_log.record(
                traceparent=traceparent,
                role=role,
                server=tool.namespace,
                tool=tool.namespaced_name,
                decision="TIMEOUT",
                scrubbed_args=scrubbed_args,
                findings=inbound_findings,
                latency_ms=elapsed_ms,
                error_code=ERR_LIMIT_OR_UNAVAILABLE,
                error_reason="timeout",
            )
            return make_error(
                msg_id,
                ERR_LIMIT_OR_UNAVAILABLE,
                str(exc),
                {
                    "reason": "timeout",
                    "server": tool.namespace,
                    "circuit_state": new_cb_state,
                    "traceparent": traceparent,
                },
            )
        except DownstreamRPCError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            # Client validation errors (-32602) should not trip server circuit breakers
            if exc.code != ERR_INVALID_PARAMS:
                new_cb_state = breaker.record_failure(exc.message)
            else:
                new_cb_state = breaker.snapshot()["state"]
            scrubbed_err_msg, _ = self.policy.scrubber.scrub_string(exc.message, direction="outbound", path="$.error")
            self.policy.audit_log.record(
                traceparent=traceparent,
                role=role,
                server=tool.namespace,
                tool=tool.namespaced_name,
                decision="ERROR",
                scrubbed_args=scrubbed_args,
                scrubbed_result_preview={"error": scrubbed_err_msg},
                findings=inbound_findings,
                latency_ms=elapsed_ms,
                error_code=exc.code,
                error_reason=scrubbed_err_msg,
            )
            if self.recorder is not None:
                self.recorder.record(
                    traceparent=traceparent,
                    role=role,
                    server=tool.namespace,
                    tool=tool.namespaced_name,
                    request_args=scrubbed_args,
                    response={"error": scrubbed_err_msg},
                    is_error=True,
                    error_code=exc.code,
                    latency_ms=elapsed_ms,
                )
            return make_error(
                msg_id,
                exc.code,
                scrubbed_err_msg,
                {
                    "server": tool.namespace,
                    "circuit_state": new_cb_state,
                    "traceparent": traceparent,
                },
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            new_cb_state = breaker.record_failure(str(exc))
            scrubbed_err_msg, _ = self.policy.scrubber.scrub_string(str(exc), direction="outbound", path="$.error")
            self.policy.audit_log.record(
                traceparent=traceparent,
                role=role,
                server=tool.namespace,
                tool=tool.namespaced_name,
                decision="ERROR",
                scrubbed_args=scrubbed_args,
                findings=inbound_findings,
                latency_ms=elapsed_ms,
                error_code=ERR_INTERNAL_ERROR,
                error_reason=scrubbed_err_msg,
            )
            return make_error(
                msg_id,
                ERR_INTERNAL_ERROR,
                scrubbed_err_msg,
                {
                    "server": tool.namespace,
                    "circuit_state": new_cb_state,
                    "traceparent": traceparent,
                },
            )

        # 6. Success -> close HALF_OPEN / clear consecutive failures
        breaker.record_success()

        # 7. Mandatory outbound scrubbing
        scrubbed_result, outbound_findings = self.policy.scrub_outbound(raw_result)
        all_findings: list[RedactionFinding] = inbound_findings + outbound_findings
        elapsed_ms = (time.perf_counter() - started) * 1000.0

        # 8. Record to hash-chained cassette (scrubbed!)
        cassette_seq: int | None = None
        schema_fp = ""
        if self.recorder is not None:
            rec_entry = self.recorder.record(
                traceparent=traceparent,
                role=role,
                server=tool.namespace,
                tool=tool.namespaced_name,
                request_args=scrubbed_args,
                response=scrubbed_result,
                is_error=bool(scrubbed_result.get("isError", False)) if isinstance(scrubbed_result, dict) else False,
                error_code=None,
                latency_ms=elapsed_ms,
            )
            cassette_seq = rec_entry["seq"]
            schema_fp = rec_entry["schema_fingerprint"]

        # 9. Audit log (strictly scrubbed)
        self.policy.audit_log.record(
            traceparent=traceparent,
            role=role,
            server=tool.namespace,
            tool=tool.namespaced_name,
            decision="ALLOW",
            scrubbed_args=scrubbed_args,
            scrubbed_result_preview=scrubbed_result,
            findings=all_findings,
            latency_ms=elapsed_ms,
        )

        final_result = dict(scrubbed_result) if isinstance(scrubbed_result, dict) else {"value": scrubbed_result}
        final_result["_meta"] = {
            "traceparent": traceparent,
            "server": tool.namespace,
            "replayed": False,
            "cassette_seq": cassette_seq,
            "latency_ms": round(elapsed_ms, 3),
            "schema_fingerprint": schema_fp,
            "redaction_count": len(all_findings),
            "redactions": [f.to_dict() for f in all_findings],
            "circuit_state": breaker.snapshot()["state"],
        }
        return make_result(msg_id, final_result)

    def invoke(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        role: str = "admin",
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        """Convenience programmatic wrapper returning the full JSON-RPC envelope."""
        meta: dict[str, Any] = {"role": role}
        if traceparent:
            meta["traceparent"] = traceparent
        reply = self.handle_message(
            {
                "jsonrpc": JSONRPC_VERSION,
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": arguments or {},
                    "_meta": meta,
                },
            },
            role=role,
        )
        assert reply is not None
        return reply

    def serve_stdio(
        self,
        in_stream: TextIO | None = None,
        out_stream: TextIO | None = None,
        *,
        role: str = "admin",
    ) -> None:
        """Serve unified MCP JSON-RPC 2.0 over stdin/stdout (BOM-safe)."""
        src = in_stream if in_stream is not None else sys.stdin
        dst = out_stream if out_stream is not None else sys.stdout
        if src is sys.stdin and hasattr(sys.stdin, "reconfigure"):
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        if dst is sys.stdout and hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        for line in src:
            if not line.strip():
                continue
            response = self.handle_raw_line(line, role=role)
            if response is not None:
                dst.write(encode_jsonrpc(response))
                dst.flush()


# ---------------------------------------------------------------------------
# Builder Helpers
# ---------------------------------------------------------------------------

def create_demo_gateway(
    *,
    mode: str = "subprocess",
    ops_fail_count: int = 0,
    ops_drift: bool = False,
    ops_slow_ms: int = 0,
    ops_timeout_s: float = 5.0,
    ops_failure_threshold: int = 2,
    ops_recovery_timeout_s: float = 0.4,
    math_rate: float = 25.0,
    math_burst: float = 25.0,
    recorder: CassetteRecorder | None = None,
    policy: PolicyEngine | None = None,
) -> MCPGateway:
    """Create and register the 3 demo MCP servers (real subprocesses or in-process)."""
    gw = MCPGateway(policy=policy, recorder=recorder)
    repo_root = str(Path(__file__).resolve().parent.parent)

    if mode == "subprocess":
        py = sys.executable
        gw.register_server(
            "math",
            StdioSubprocessTransport([py, "-m", "mcprouter.demo_servers", "calc"], cwd=repo_root),
            timeout_s=5.0,
            rate_limit=TokenBucket(rate_per_sec=math_rate, burst=math_burst),
            circuit_breaker=CircuitBreaker(failure_threshold=3, recovery_timeout_s=1.0),
        )
        gw.register_server(
            "notes",
            StdioSubprocessTransport([py, "-m", "mcprouter.demo_servers", "notes"], cwd=repo_root),
            timeout_s=5.0,
            rate_limit=TokenBucket(rate_per_sec=25.0, burst=25.0),
            circuit_breaker=CircuitBreaker(failure_threshold=3, recovery_timeout_s=1.0),
        )
        gw.register_server(
            "ops",
            StdioSubprocessTransport(
                [py, "-m", "mcprouter.demo_servers", "ops"],
                env={
                    "FLAKY_FAIL_COUNT": str(ops_fail_count),
                    "FLAKY_DRIFT": "1" if ops_drift else "0",
                    "FLAKY_SLOW_MS": str(ops_slow_ms),
                },
                cwd=repo_root,
            ),
            timeout_s=ops_timeout_s,
            rate_limit=TokenBucket(rate_per_sec=25.0, burst=25.0),
            circuit_breaker=CircuitBreaker(
                failure_threshold=ops_failure_threshold,
                recovery_timeout_s=ops_recovery_timeout_s,
            ),
        )
    elif mode == "inproc":
        calc = build_calc_server()
        notes = build_notes_server()
        ops = build_flaky_ops_server(fail_count=ops_fail_count, drift=ops_drift, slow_ms=ops_slow_ms)
        gw.register_server(
            "math",
            InProcessTransport(calc.handle_raw_line, name="calc_server"),
            rate_limit=TokenBucket(rate_per_sec=math_rate, burst=math_burst),
        )
        gw.register_server(
            "notes",
            InProcessTransport(notes.handle_raw_line, name="notes_server"),
        )
        gw.register_server(
            "ops",
            InProcessTransport(ops.handle_raw_line, name="flaky_ops_server"),
            timeout_s=ops_timeout_s,
            circuit_breaker=CircuitBreaker(
                failure_threshold=ops_failure_threshold,
                recovery_timeout_s=ops_recovery_timeout_s,
            ),
        )
    else:
        raise ValueError(f"Unsupported demo gateway mode: {mode}")
    return gw


def load_gateway_from_config(
    config_path: str | Path,
    *,
    recorder: CassetteRecorder | None = None,
    audit_log_path: str | Path | None = None,
) -> MCPGateway:
    """Load downstream stdio servers and optional RBAC policy from a JSON config file."""
    from .policy import AuditLog, RBACPolicy

    raw = json.loads(Path(config_path).read_text(encoding="utf-8-sig"))
    rbac = RBACPolicy.from_dict(raw["rbac"]) if "rbac" in raw else None
    audit = AuditLog(file_path=audit_log_path) if audit_log_path else None
    policy = PolicyEngine(rbac=rbac, audit_log=audit)
    gw = MCPGateway(policy=policy, recorder=recorder)

    servers = raw.get("servers", [])
    if not isinstance(servers, list) or not servers:
        raise ValueError("Config file must contain a non-empty 'servers' array")
    for spec in servers:
        ns = spec["namespace"]
        cmd = spec["command"]
        if isinstance(cmd, str):
            command = [cmd, *spec.get("args", [])]
        else:
            command = [*cmd, *spec.get("args", [])]
        rl_cfg = spec.get("rate_limit", {})
        cb_cfg = spec.get("circuit_breaker", {})
        gw.register_server(
            ns,
            StdioSubprocessTransport(
                command,
                env=spec.get("env"),
                cwd=spec.get("cwd"),
            ),
            timeout_s=float(spec.get("timeout_s", 5.0)),
            rate_limit=TokenBucket(
                rate_per_sec=float(rl_cfg.get("rate_per_sec", 25.0)),
                burst=float(rl_cfg.get("burst", 25.0)),
            ),
            circuit_breaker=CircuitBreaker(
                failure_threshold=int(cb_cfg.get("failure_threshold", 3)),
                recovery_timeout_s=float(cb_cfg.get("recovery_timeout_s", 2.0)),
            ),
        )
    return gw
