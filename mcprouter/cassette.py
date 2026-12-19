"""Tamper-evident hash-chained JSONL cassette recorder, offline replayer, and schema drift detector."""

from __future__ import annotations

import collections
import dataclasses
import datetime
import hashlib
import json
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from .protocol import canonical_json

CASSETTE_VERSION = "1.0"
GENESIS_HASH = "0" * 64


class CassetteTamperError(ValueError):
    """Raised when hash-chain verification detects tampering or corruption."""

    def __init__(self, message: str, seq: int | None = None, errors: list[dict[str, Any]] | None = None) -> None:
        super().__init__(message)
        self.seq = seq
        self.errors = errors or []


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def _sha256_obj(obj: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def digest_args(arguments: Any) -> str:
    """Stable SHA-256 hex digest of scrubbed canonical tool arguments."""
    return hashlib.sha256(canonical_json(arguments).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Schema Inference & Drift Detection
# ---------------------------------------------------------------------------

def infer_schema(value: Any) -> dict[str, Any]:
    """Infer a deterministic structural schema fingerprint from a JSON value."""
    if value is None:
        return {"type": "null"}
    if isinstance(value, bool):
        return {"type": "bool"}
    if isinstance(value, int):
        return {"type": "int"}
    if isinstance(value, float):
        return {"type": "float"}
    if isinstance(value, str):
        return {"type": "str"}
    if isinstance(value, list):
        item_schemas = [infer_schema(item) for item in value]
        if not item_schemas:
            return {"type": "list", "items": {"type": "any"}}
        # Merge unique item shapes deterministically
        unique: dict[str, dict[str, Any]] = {}
        for sch in item_schemas:
            unique[canonical_json(sch)] = sch
        if len(unique) == 1:
            return {"type": "list", "items": next(iter(unique.values()))}
        return {"type": "list", "items": _merge_object_or_union(list(unique.values()))}
    if isinstance(value, dict):
        props = {str(k): infer_schema(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
        return {"type": "dict", "properties": props}
    return {"type": type(value).__name__}


def _merge_object_or_union(schemas: list[dict[str, Any]]) -> dict[str, Any]:
    if all(s.get("type") == "dict" for s in schemas):
        all_keys: set[str] = set()
        for s in schemas:
            all_keys.update(s.get("properties", {}).keys())
        merged_props: dict[str, Any] = {}
        for key in sorted(all_keys):
            sub_list = [s["properties"][key] for s in schemas if key in s.get("properties", {})]
            uniq = {canonical_json(sub): sub for sub in sub_list}
            if len(uniq) == 1:
                merged_props[key] = next(iter(uniq.values()))
            else:
                merged_props[key] = {"type": "union", "variants": [uniq[k] for k in sorted(uniq)]}
        return {"type": "dict", "properties": merged_props}
    uniq = {canonical_json(s): s for s in schemas}
    return {"type": "union", "variants": [uniq[k] for k in sorted(uniq)]}


def extract_semantic_payload(result: Any) -> Any:
    """Unwrap structured JSON inside MCP tool responses for meaningful schema checks."""
    if isinstance(result, dict):
        if "structuredContent" in result and result["structuredContent"] is not None:
            return result["structuredContent"]
        content = result.get("content")
        if isinstance(content, list) and content:
            first = content[0]
            if isinstance(first, dict) and first.get("type") == "text":
                text = first.get("text", "")
                if isinstance(text, str):
                    stripped = text.strip()
                    if (stripped.startswith("{") and stripped.endswith("}")) or (
                        stripped.startswith("[") and stripped.endswith("]")
                    ):
                        try:
                            return json.loads(stripped)
                        except json.JSONDecodeError:
                            return result
    return result


def schema_fingerprint(value: Any) -> str:
    """Return a short deterministic SHA-256 fingerprint of a value's schema."""
    return hashlib.sha256(canonical_json(infer_schema(value)).encode("utf-8")).hexdigest()[:16]


def diff_schemas(
    baseline: dict[str, Any],
    current: dict[str, Any],
    path: str = "$",
) -> list[dict[str, Any]]:
    """Compare two inferred schemas and emit structured drift entries."""
    diffs: list[dict[str, Any]] = []
    b_type = baseline.get("type")
    c_type = current.get("type")

    if b_type != c_type:
        diffs.append(
            {
                "kind": "type_changed",
                "path": path,
                "breaking": True,
                "baseline": b_type,
                "current": c_type,
            }
        )
        return diffs

    if b_type == "dict":
        b_props = baseline.get("properties", {})
        c_props = current.get("properties", {})
        for key in sorted(b_props.keys()):
            if key not in c_props:
                diffs.append(
                    {
                        "kind": "removed_field",
                        "path": f"{path}.{key}",
                        "breaking": True,
                        "baseline": b_props[key].get("type"),
                        "current": None,
                    }
                )
            else:
                diffs.extend(diff_schemas(b_props[key], c_props[key], f"{path}.{key}"))
        for key in sorted(c_props.keys()):
            if key not in b_props:
                diffs.append(
                    {
                        "kind": "added_field",
                        "path": f"{path}.{key}",
                        "breaking": False,
                        "baseline": None,
                        "current": c_props[key].get("type"),
                    }
                )
    elif b_type == "list":
        b_items = baseline.get("items", {"type": "any"})
        c_items = current.get("items", {"type": "any"})
        if b_items.get("type") != "any" and c_items.get("type") != "any":
            diffs.extend(diff_schemas(b_items, c_items, f"{path}[]"))
    elif b_type == "union":
        if canonical_json(baseline) != canonical_json(current):
            diffs.append(
                {
                    "kind": "union_changed",
                    "path": path,
                    "breaking": True,
                    "baseline": baseline,
                    "current": current,
                }
            )
    return diffs


def classify_drift(baseline_value: Any, current_value: Any) -> dict[str, Any]:
    """Compare baseline vs current tool output shapes."""
    b_schema = infer_schema(extract_semantic_payload(baseline_value))
    c_schema = infer_schema(extract_semantic_payload(current_value))
    diffs = diff_schemas(b_schema, c_schema)
    breaking = any(d["breaking"] for d in diffs)
    if not diffs:
        summary = "no_drift"
    elif breaking:
        summary = f"breaking_drift ({len(diffs)} changes)"
    else:
        summary = f"non_breaking_drift ({len(diffs)} additions)"
    return {
        "has_drift": bool(diffs),
        "breaking": breaking,
        "summary": summary,
        "baseline_fingerprint": hashlib.sha256(canonical_json(b_schema).encode("utf-8")).hexdigest()[:16],
        "current_fingerprint": hashlib.sha256(canonical_json(c_schema).encode("utf-8")).hexdigest()[:16],
        "diffs": diffs,
    }


# ---------------------------------------------------------------------------
# Hash-Chained Cassette Recorder
# ---------------------------------------------------------------------------

class CassetteRecorder:
    """Records scrubbed MCP tool exchanges to a tamper-evident hash-chained JSONL file."""

    def __init__(
        self,
        path: str | Path | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.path = Path(path) if path else None
        self.cassette_id = f"cas-{uuid.uuid4().hex[:12]}"
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self.entries: list[dict[str, Any]] = []

        header_body: dict[str, Any] = {
            "type": "header",
            "version": CASSETTE_VERSION,
            "cassette_id": self.cassette_id,
            "created_at": _utc_now_iso(),
            "prev_hash": GENESIS_HASH,
            "metadata": metadata or {},
        }
        header_hash = _sha256_obj(header_body)
        self.header = {**header_body, "hash": header_hash}
        self._prev_hash = header_hash

        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("w", encoding="utf-8") as fh:
                fh.write(canonical_json(self.header) + "\n")

    def record(
        self,
        *,
        traceparent: str,
        role: str,
        server: str,
        tool: str,
        request_args: Any,
        response: Any,
        is_error: bool = False,
        error_code: int | None = None,
        latency_ms: float = 0.0,
    ) -> dict[str, Any]:
        payload_for_schema = extract_semantic_payload(response)
        sch = infer_schema(payload_for_schema)
        fp = hashlib.sha256(canonical_json(sch).encode("utf-8")).hexdigest()[:16]

        with self._lock:
            self._seq += 1
            body: dict[str, Any] = {
                "type": "entry",
                "seq": self._seq,
                "timestamp": _utc_now_iso(),
                "prev_hash": self._prev_hash,
                "traceparent": traceparent,
                "role": role,
                "server": server,
                "tool": tool,
                "request_args": request_args,
                "args_digest": digest_args(request_args),
                "response": response,
                "is_error": is_error,
                "error_code": error_code,
                "latency_ms": round(latency_ms, 3),
                "schema": sch,
                "schema_fingerprint": fp,
            }
            entry_hash = _sha256_obj(body)
            entry = {**body, "hash": entry_hash}
            self._prev_hash = entry_hash
            self.entries.append(entry)
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(canonical_json(entry) + "\n")
            return entry

    def head_hash(self) -> str:
        with self._lock:
            return self._prev_hash

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "cassette_id": self.cassette_id,
                "path": str(self.path) if self.path else None,
                "entry_count": len(self.entries),
                "head_hash": self._prev_hash,
                "entries": list(self.entries),
            }


# ---------------------------------------------------------------------------
# Integrity Verification & Offline Replay
# ---------------------------------------------------------------------------

def verify_cassette_lines(lines: list[str]) -> dict[str, Any]:
    """Verify hash-chain integrity across JSONL lines."""
    errors: list[dict[str, Any]] = []
    header: dict[str, Any] | None = None
    entries: list[dict[str, Any]] = []
    expected_prev = GENESIS_HASH
    expected_seq = 1

    non_empty = [line.lstrip("\ufeff").strip() for line in lines if line.strip()]
    if not non_empty:
        return {
            "valid": False,
            "cassette_id": None,
            "entry_count": 0,
            "head_hash": GENESIS_HASH,
            "errors": [{"seq": 0, "reason": "empty_cassette"}],
            "header": None,
            "entries": [],
        }

    for line_no, raw in enumerate(non_empty, start=1):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append({"line": line_no, "seq": expected_seq if header else 0, "reason": f"invalid_json:{exc.msg}"})
            break
        if not isinstance(obj, dict):
            errors.append({"line": line_no, "seq": expected_seq if header else 0, "reason": "non_object_line"})
            break

        recorded_hash = obj.get("hash")
        body = {k: v for k, v in obj.items() if k != "hash"}
        computed_hash = _sha256_obj(body)

        if line_no == 1:
            if obj.get("type") != "header":
                errors.append({"line": line_no, "seq": 0, "reason": "missing_header"})
            if obj.get("prev_hash") != GENESIS_HASH:
                errors.append({"line": line_no, "seq": 0, "reason": "bad_genesis_hash"})
            if recorded_hash != computed_hash:
                errors.append(
                    {
                        "line": line_no,
                        "seq": 0,
                        "reason": "header_hash_mismatch",
                        "expected": computed_hash,
                        "actual": recorded_hash,
                    }
                )
            header = obj
            expected_prev = str(recorded_hash or "")
            continue

        if obj.get("type") != "entry":
            errors.append({"line": line_no, "seq": obj.get("seq", expected_seq), "reason": "unexpected_record_type"})
        if obj.get("seq") != expected_seq:
            errors.append(
                {
                    "line": line_no,
                    "seq": expected_seq,
                    "reason": "seq_mismatch",
                    "expected": expected_seq,
                    "actual": obj.get("seq"),
                }
            )
        if obj.get("prev_hash") != expected_prev:
            errors.append(
                {
                    "line": line_no,
                    "seq": expected_seq,
                    "reason": "chain_broken",
                    "expected": expected_prev,
                    "actual": obj.get("prev_hash"),
                }
            )
        if recorded_hash != computed_hash:
            errors.append(
                {
                    "line": line_no,
                    "seq": expected_seq,
                    "reason": "entry_hash_mismatch",
                    "expected": computed_hash,
                    "actual": recorded_hash,
                }
            )
        entries.append(obj)
        expected_prev = str(recorded_hash or "")
        expected_seq += 1

    return {
        "valid": not errors,
        "cassette_id": header.get("cassette_id") if header else None,
        "entry_count": len(entries),
        "head_hash": expected_prev,
        "errors": errors,
        "header": header,
        "entries": entries,
    }


def verify_cassette(path: str | Path) -> dict[str, Any]:
    """Read and verify a JSONL cassette file on disk."""
    cassette_path = Path(path)
    lines = cassette_path.read_text(encoding="utf-8").splitlines()
    result = verify_cassette_lines(lines)
    result["path"] = str(cassette_path)
    return result


@dataclasses.dataclass
class ReplayMatch:
    seq: int
    tool: str
    server: str
    response: Any
    is_error: bool
    error_code: int | None
    original_latency_ms: float
    schema_fingerprint: str
    schema: dict[str, Any]
    traceparent: str


class CassetteReplayer:
    """Deterministic offline replayer for tamper-verified JSONL cassettes."""

    def __init__(
        self,
        entries: list[dict[str, Any]],
        *,
        cassette_id: str | None = None,
        head_hash: str = GENESIS_HASH,
        strict: bool = True,
    ) -> None:
        self.cassette_id = cassette_id
        self.head_hash = head_hash
        self.entries = list(entries)
        self.strict = strict
        self._queues: dict[tuple[str, str], collections.deque[dict[str, Any]]] = collections.defaultdict(
            collections.deque
        )
        self._last_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.reset()

    @classmethod
    def from_file(cls, path: str | Path, *, verify: bool = True, strict: bool = True) -> "CassetteReplayer":
        report = verify_cassette(path)
        if verify and not report["valid"]:
            first = report["errors"][0]
            raise CassetteTamperError(
                f"Cassette verification failed at seq={first.get('seq')}: {first.get('reason')}",
                seq=first.get("seq"),
                errors=report["errors"],
            )
        return cls(
            report["entries"],
            cassette_id=report.get("cassette_id"),
            head_hash=report.get("head_hash", GENESIS_HASH),
            strict=strict,
        )

    @classmethod
    def from_recorder(cls, recorder: CassetteRecorder, *, strict: bool = True) -> "CassetteReplayer":
        snap = recorder.snapshot()
        return cls(
            snap["entries"],
            cassette_id=snap["cassette_id"],
            head_hash=snap["head_hash"],
            strict=strict,
        )

    def reset(self) -> None:
        with self._lock:
            self._queues.clear()
            self._last_by_key.clear()
            for entry in self.entries:
                key = (entry["tool"], entry["args_digest"])
                self._queues[key].append(entry)
                self._last_by_key[key] = entry

    def match(self, tool: str, arguments: Any) -> ReplayMatch:
        key = (tool, digest_args(arguments))
        with self._lock:
            queue = self._queues.get(key)
            if queue:
                entry = queue.popleft()
            elif not self.strict and key in self._last_by_key:
                entry = self._last_by_key[key]
            else:
                raise KeyError(f"No recorded cassette entry for tool='{tool}' with matching args")
        return ReplayMatch(
            seq=entry["seq"],
            tool=entry["tool"],
            server=entry["server"],
            response=entry["response"],
            is_error=bool(entry.get("is_error", False)),
            error_code=entry.get("error_code"),
            original_latency_ms=float(entry.get("latency_ms", 0.0)),
            schema_fingerprint=entry.get("schema_fingerprint", ""),
            schema=entry.get("schema", {}),
            traceparent=entry.get("traceparent", ""),
        )


def replay_compare(
    entries: list[dict[str, Any]],
    invoker: Callable[[str, str, Any], tuple[Any, bool, int | None]],
) -> dict[str, Any]:
    """Compare recorded cassette outputs against a live/mock invoker for parity & schema drift.

    ``invoker(role, tool, arguments)`` returns ``(response, is_error, error_code)``.
    """
    results: list[dict[str, Any]] = []
    parity_ok = 0
    drift_count = 0
    breaking_count = 0

    for entry in entries:
        tool = entry["tool"]
        role = entry.get("role", "admin")
        args = entry.get("request_args", {})
        baseline_resp = entry.get("response")
        baseline_err = bool(entry.get("is_error", False))

        actual_resp, actual_err, actual_code = invoker(role, tool, args)
        drift = classify_drift(baseline_resp, actual_resp)
        exact_match = (canonical_json(baseline_resp) == canonical_json(actual_resp)) and (
            baseline_err == actual_err
        )
        if exact_match and not drift["has_drift"]:
            parity_ok += 1
        if drift["has_drift"]:
            drift_count += 1
        if drift["breaking"]:
            breaking_count += 1

        results.append(
            {
                "seq": entry["seq"],
                "tool": tool,
                "server": entry.get("server", ""),
                "exact_match": exact_match,
                "baseline_error": baseline_err,
                "actual_error": actual_err,
                "actual_error_code": actual_code,
                "drift": drift,
            }
        )

    return {
        "total": len(entries),
        "parity_ok": parity_ok,
        "drift_count": drift_count,
        "breaking_count": breaking_count,
        "has_breaking_drift": breaking_count > 0,
        "items": results,
    }
