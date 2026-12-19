"""RBAC policy engine, bidirectional PII scrubber, rate limiter, circuit breaker, and audit log."""

from __future__ import annotations

import collections
import dataclasses
import datetime
import fnmatch
import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .protocol import canonical_json, propagate_traceparent


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


# ---------------------------------------------------------------------------
# RBAC Policy
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class RoleRule:
    allow: tuple[str, ...]
    deny: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    role: str
    tool: str
    reason: str
    matched_pattern: str = ""


DEFAULT_ROLE_RULES: dict[str, RoleRule] = {
    "viewer": RoleRule(
        allow=("math.*", "notes.list", "notes.get", "notes.search", "ops.status", "ops.health"),
        deny=("ops.deploy", "ops.restart", "ops.exec", "notes.write", "notes.delete"),
    ),
    "developer": RoleRule(
        allow=(
            "math.*",
            "notes.list",
            "notes.get",
            "notes.search",
            "notes.write",
            "ops.status",
            "ops.health",
            "ops.logs",
        ),
        deny=("ops.deploy", "ops.restart", "ops.exec", "notes.delete"),
    ),
    "operator": RoleRule(
        allow=("math.*", "notes.list", "notes.get", "notes.search", "ops.*"),
        deny=("notes.delete", "ops.exec_raw"),
    ),
    "admin": RoleRule(
        allow=("*",),
        deny=(),
    ),
}


class RBACPolicy:
    """Per-role glob allowlist/denylist evaluator where deny always wins."""

    def __init__(self, rules: dict[str, RoleRule] | None = None) -> None:
        self.rules: dict[str, RoleRule] = dict(rules) if rules is not None else dict(DEFAULT_ROLE_RULES)

    @classmethod
    def from_dict(cls, raw: dict[str, dict[str, list[str]]]) -> "RBACPolicy":
        rules: dict[str, RoleRule] = {}
        for role, spec in raw.items():
            rules[role] = RoleRule(
                allow=tuple(spec.get("allow", [])),
                deny=tuple(spec.get("deny", [])),
            )
        return cls(rules=rules)

    def roles(self) -> list[str]:
        return sorted(self.rules.keys())

    def evaluate(self, role: str, tool_name: str) -> AccessDecision:
        rule = self.rules.get(role)
        if rule is None:
            return AccessDecision(
                allowed=False,
                role=role,
                tool=tool_name,
                reason=f"unknown_role:{role}",
            )
        for pattern in rule.deny:
            if fnmatch.fnmatchcase(tool_name, pattern):
                return AccessDecision(
                    allowed=False,
                    role=role,
                    tool=tool_name,
                    reason="explicit_deny",
                    matched_pattern=pattern,
                )
        for pattern in rule.allow:
            if fnmatch.fnmatchcase(tool_name, pattern):
                return AccessDecision(
                    allowed=True,
                    role=role,
                    tool=tool_name,
                    reason="allowlist_match",
                    matched_pattern=pattern,
                )
        return AccessDecision(
            allowed=False,
            role=role,
            tool=tool_name,
            reason="default_deny",
        )


# ---------------------------------------------------------------------------
# Bidirectional PII & Secret Scrubber
# ---------------------------------------------------------------------------

def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        num = ord(ch) - 48
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_|-)(?:password|passwd|secret|api_?key|access_?token|auth_?token|refresh_?token|private_?key|client_?secret|token|authorization)(?:$|_|-)",
    re.IGNORECASE,
)

# Ordered from highest specificity to lower specificity
_SCRUB_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    ),
    (
        "api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b"
        ),
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "cn_id",
        re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
    ),
    (
        "ssn",
        re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    ),
    (
        "phone",
        re.compile(r"(?<!\d)(?:(?:\+86[\s-]?)?1[3-9]\d{9}|\+\d{1,3}[\s-]\d{3,4}[\s-]\d{3,4}[\s-]\d{3,4}|\d{3}-\d{3}-\d{4})(?!\d)"),
    ),
    (
        "secret_assignment",
        re.compile(
            r"(?i)\b(api[_-]?key|password|passwd|secret|access[_-]?token|auth[_-]?token)\s*[:=]\s*(['\"]?)([^\s'\",;}{]{6,})\2"
        ),
    ),
]

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


@dataclasses.dataclass(frozen=True)
class RedactionFinding:
    """Metadata-only finding record. NEVER contains raw sensitive text."""

    direction: str  # "inbound" | "outbound" | "preview"
    path: str
    category: str
    original_len: int
    mask: str
    sha256_prefix: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _digest_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:10]


class PIIScrubber:
    """Mandatory bidirectional PII & secret scrubber with zero raw retention."""

    def scrub_string(
        self,
        text: str,
        *,
        direction: str = "outbound",
        path: str = "$",
    ) -> tuple[str, list[RedactionFinding]]:
        findings: list[RedactionFinding] = []
        current = text

        for category, pattern in _SCRUB_PATTERNS:
            if category == "secret_assignment":
                def _repl_assign(match: re.Match[str]) -> str:
                    key, quote, val = match.group(1), match.group(2), match.group(3)
                    if val.startswith("[REDACTED:"):
                        return match.group(0)
                    mask = "[REDACTED:secret_field]"
                    findings.append(
                        RedactionFinding(
                            direction=direction,
                            path=path,
                            category="secret_field",
                            original_len=len(val),
                            mask=mask,
                            sha256_prefix=_digest_prefix(val),
                        )
                    )
                    return f"{key}={quote}{mask}{quote}"

                current = pattern.sub(_repl_assign, current)
                continue

            def _repl(match: re.Match[str], cat: str = category) -> str:
                raw = match.group(0)
                if raw.startswith("[REDACTED:"):
                    return raw
                mask = f"[REDACTED:{cat}]"
                if cat == "bearer_token":
                    mask = "Bearer [REDACTED:bearer_token]"
                findings.append(
                    RedactionFinding(
                        direction=direction,
                        path=path,
                        category=cat,
                        original_len=len(raw),
                        mask=f"[REDACTED:{cat}]",
                        sha256_prefix=_digest_prefix(raw),
                    )
                )
                return mask

            current = pattern.sub(_repl, current)

        def _repl_card(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = re.sub(r"[ -]", "", raw)
            if not _luhn_valid(digits):
                return raw
            mask = "[REDACTED:credit_card]"
            findings.append(
                RedactionFinding(
                    direction=direction,
                    path=path,
                    category="credit_card",
                    original_len=len(raw),
                    mask=mask,
                    sha256_prefix=_digest_prefix(digits),
                )
            )
            return mask

        current = _CARD_CANDIDATE_RE.sub(_repl_card, current)

        # If string itself looks like embedded JSON (common in MCP content[].text),
        # scrub inside JSON keys as well so secret_field names are masked.
        stripped = current.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                scrubbed_obj, nested = self.scrub_value(
                    parsed,
                    direction=direction,
                    path=f"{path}:json",
                )
                if nested:
                    findings.extend(nested)
                    current = json.dumps(scrubbed_obj, ensure_ascii=False)

        return current, findings

    def scrub_value(
        self,
        value: Any,
        *,
        direction: str = "outbound",
        path: str = "$",
    ) -> tuple[Any, list[RedactionFinding]]:
        findings: list[RedactionFinding] = []
        if isinstance(value, str):
            return self.scrub_string(value, direction=direction, path=path)
        if isinstance(value, list):
            out_list = []
            for idx, item in enumerate(value):
                cleaned, sub = self.scrub_value(item, direction=direction, path=f"{path}[{idx}]")
                out_list.append(cleaned)
                findings.extend(sub)
            return out_list, findings
        if isinstance(value, dict):
            out_dict: dict[str, Any] = {}
            for key, item in value.items():
                child_path = f"{path}.{key}"
                if (
                    isinstance(key, str)
                    and _SENSITIVE_KEY_RE.search(key)
                    and isinstance(item, str)
                    and item
                    and not item.startswith("[REDACTED:")
                ):
                    mask = "[REDACTED:secret_field]"
                    findings.append(
                        RedactionFinding(
                            direction=direction,
                            path=child_path,
                            category="secret_field",
                            original_len=len(item),
                            mask=mask,
                            sha256_prefix=_digest_prefix(item),
                        )
                    )
                    out_dict[key] = mask
                else:
                    cleaned, sub = self.scrub_value(item, direction=direction, path=child_path)
                    out_dict[key] = cleaned
                    findings.extend(sub)
            return out_dict, findings
        return value, findings


# ---------------------------------------------------------------------------
# Token-Bucket Rate Limiter
# ---------------------------------------------------------------------------

class TokenBucket:
    """Thread-safe per-server token-bucket rate limiter."""

    def __init__(
        self,
        rate_per_sec: float = 20.0,
        burst: float = 20.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if rate_per_sec <= 0 or burst <= 0:
            raise ValueError("rate_per_sec and burst must be positive")
        self.rate_per_sec = float(rate_per_sec)
        self.burst = float(burst)
        self._clock = clock
        self._tokens = float(burst)
        self._last_refill = clock()
        self._allowed = 0
        self._rejected = 0
        self._lock = threading.Lock()

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0:
            self._tokens = min(self.burst, self._tokens + elapsed * self.rate_per_sec)
            self._last_refill = now

    def allow(self, cost: float = 1.0) -> tuple[bool, int, float]:
        with self._lock:
            now = self._clock()
            self._refill(now)
            if self._tokens >= cost:
                self._tokens -= cost
                self._allowed += 1
                return True, 0, round(self._tokens, 3)
            deficit = cost - self._tokens
            retry_after_ms = max(1, int((deficit / self.rate_per_sec) * 1000))
            self._rejected += 1
            return False, retry_after_ms, round(self._tokens, 3)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._refill(self._clock())
            return {
                "rate_per_sec": self.rate_per_sec,
                "burst": self.burst,
                "tokens_available": round(self._tokens, 2),
                "allowed_total": self._allowed,
                "rejected_total": self._rejected,
            }


# ---------------------------------------------------------------------------
# Circuit Breaker (CLOSED -> OPEN -> HALF_OPEN -> CLOSED)
# ---------------------------------------------------------------------------

STATE_CLOSED = "CLOSED"
STATE_OPEN = "OPEN"
STATE_HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    """Thread-safe per-server circuit breaker with state transition history."""

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout_s: float = 2.0,
        half_open_successes: int = 1,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1 or recovery_timeout_s < 0 or half_open_successes < 1:
            raise ValueError("Invalid circuit breaker parameters")
        self.failure_threshold = failure_threshold
        self.recovery_timeout_s = float(recovery_timeout_s)
        self.half_open_successes = half_open_successes
        self._clock = clock
        self._state = STATE_CLOSED
        self._consecutive_failures = 0
        self._consecutive_half_open_successes = 0
        self._opened_at: float | None = None
        self._total_opens = 0
        self._last_error = ""
        self._transitions: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def _record_transition(self, old: str, new: str, reason: str) -> None:
        if old == new:
            return
        self._transitions.append(
            {
                "at": _utc_now_iso(),
                "from": old,
                "to": new,
                "reason": reason,
            }
        )
        if len(self._transitions) > 50:
            self._transitions = self._transitions[-50:]

    def before_call(self) -> tuple[bool, str, float]:
        """Return ``(allowed, state, cooldown_remaining_s)``."""
        with self._lock:
            now = self._clock()
            if self._state == STATE_OPEN:
                assert self._opened_at is not None
                elapsed = now - self._opened_at
                if elapsed >= self.recovery_timeout_s:
                    old = self._state
                    self._state = STATE_HALF_OPEN
                    self._consecutive_half_open_successes = 0
                    self._record_transition(old, self._state, "cooldown_elapsed")
                    return True, self._state, 0.0
                return False, self._state, round(max(0.0, self.recovery_timeout_s - elapsed), 3)
            return True, self._state, 0.0

    def record_success(self) -> str:
        with self._lock:
            self._consecutive_failures = 0
            if self._state == STATE_HALF_OPEN:
                self._consecutive_half_open_successes += 1
                if self._consecutive_half_open_successes >= self.half_open_successes:
                    old = self._state
                    self._state = STATE_CLOSED
                    self._opened_at = None
                    self._consecutive_half_open_successes = 0
                    self._record_transition(old, self._state, "probe_succeeded")
            return self._state

    def record_failure(self, error: str = "") -> str:
        with self._lock:
            now = self._clock()
            self._last_error = error[:200]
            self._consecutive_failures += 1
            if self._state == STATE_HALF_OPEN:
                old = self._state
                self._state = STATE_OPEN
                self._opened_at = now
                self._total_opens += 1
                self._consecutive_half_open_successes = 0
                self._record_transition(old, self._state, "probe_failed")
            elif self._state == STATE_CLOSED and self._consecutive_failures >= self.failure_threshold:
                old = self._state
                self._state = STATE_OPEN
                self._opened_at = now
                self._total_opens += 1
                self._record_transition(old, self._state, "failure_threshold_reached")
            return self._state

    def reset(self) -> str:
        with self._lock:
            old = self._state
            self._state = STATE_CLOSED
            self._consecutive_failures = 0
            self._consecutive_half_open_successes = 0
            self._opened_at = None
            self._record_transition(old, self._state, "manual_reset")
            return self._state

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            cooldown = 0.0
            if self._state == STATE_OPEN and self._opened_at is not None:
                cooldown = round(max(0.0, self.recovery_timeout_s - (self._clock() - self._opened_at)), 3)
            return {
                "state": self._state,
                "consecutive_failures": self._consecutive_failures,
                "failure_threshold": self.failure_threshold,
                "recovery_timeout_s": self.recovery_timeout_s,
                "cooldown_remaining_s": cooldown,
                "total_opens": self._total_opens,
                "last_error": self._last_error,
                "transitions": list(self._transitions[-10:]),
            }


# ---------------------------------------------------------------------------
# Scrubbed Audit Log
# ---------------------------------------------------------------------------

class AuditLog:
    """Bounded in-memory + optional JSONL audit log containing ONLY scrubbed data."""

    def __init__(self, max_entries: int = 500, file_path: str | Path | None = None) -> None:
        self._entries: collections.deque[dict[str, Any]] = collections.deque(maxlen=max_entries)
        self._file_path = Path(file_path) if file_path else None
        self._seq = 0
        self._totals: dict[str, int] = collections.Counter()
        self._redaction_totals: dict[str, int] = collections.Counter()
        self._lock = threading.Lock()
        if self._file_path:
            self._file_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        *,
        traceparent: str,
        role: str,
        server: str,
        tool: str,
        decision: str,
        scrubbed_args: Any,
        scrubbed_result_preview: Any = None,
        findings: list[RedactionFinding] | None = None,
        latency_ms: float = 0.0,
        error_code: int | None = None,
        error_reason: str = "",
        replayed: bool = False,
    ) -> dict[str, Any]:
        finding_list = findings or []
        entry_findings = [f.to_dict() for f in finding_list]
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "timestamp": _utc_now_iso(),
                "traceparent": traceparent,
                "role": role,
                "server": server,
                "tool": tool,
                "decision": decision,
                "latency_ms": round(latency_ms, 3),
                "error_code": error_code,
                "error_reason": error_reason,
                "replayed": replayed,
                "redaction_count": len(entry_findings),
                "redactions": entry_findings,
                "arguments": scrubbed_args,
                "result_preview": scrubbed_result_preview,
            }
            self._entries.append(entry)
            self._totals[decision] += 1
            for f in finding_list:
                self._redaction_totals[f.category] += 1
            if self._file_path:
                with self._file_path.open("a", encoding="utf-8") as fh:
                    fh.write(canonical_json(entry) + "\n")
            return entry

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._entries)
        return items[-max(1, limit):][::-1]

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_events": self._seq,
                "by_decision": dict(self._totals),
                "redactions_by_category": dict(self._redaction_totals),
                "total_redactions": sum(self._redaction_totals.values()),
            }


# ---------------------------------------------------------------------------
# Unified PolicyEngine
# ---------------------------------------------------------------------------

class PolicyEngine:
    """Combines RBAC, bidirectional PII scrubbing, rate limits, breakers, and audit."""

    def __init__(
        self,
        rbac: RBACPolicy | None = None,
        scrubber: PIIScrubber | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        self.rbac = rbac or RBACPolicy()
        self.scrubber = scrubber or PIIScrubber()
        self.audit_log = audit_log or AuditLog()
        self._limiters: dict[str, TokenBucket] = {}
        self._breakers: dict[str, CircuitBreaker] = {}
        self._lock = threading.Lock()

    def configure_server(
        self,
        server: str,
        *,
        rate_limit: TokenBucket | None = None,
        circuit_breaker: CircuitBreaker | None = None,
    ) -> None:
        with self._lock:
            self._limiters[server] = rate_limit or TokenBucket(rate_per_sec=25.0, burst=25.0)
            self._breakers[server] = circuit_breaker or CircuitBreaker(
                failure_threshold=3,
                recovery_timeout_s=2.0,
            )

    def get_limiter(self, server: str) -> TokenBucket:
        with self._lock:
            if server not in self._limiters:
                self._limiters[server] = TokenBucket()
            return self._limiters[server]

    def get_breaker(self, server: str) -> CircuitBreaker:
        with self._lock:
            if server not in self._breakers:
                self._breakers[server] = CircuitBreaker()
            return self._breakers[server]

    def check_rbac(self, role: str, tool: str) -> AccessDecision:
        return self.rbac.evaluate(role, tool)

    def prepare_traceparent(self, incoming: str | None) -> str:
        return propagate_traceparent(incoming)

    def scrub_inbound(self, arguments: Any) -> tuple[Any, list[RedactionFinding]]:
        return self.scrubber.scrub_value(arguments, direction="inbound", path="$.arguments")

    def scrub_outbound(self, result: Any) -> tuple[Any, list[RedactionFinding]]:
        return self.scrubber.scrub_value(result, direction="outbound", path="$.result")

    def preview_scrub(self, payload: Any) -> dict[str, Any]:
        """Scrub synthetic input for live diff UI without persisting to audit log."""
        cleaned, findings = self.scrubber.scrub_value(payload, direction="preview", path="$")
        return {
            "before": payload,
            "after": cleaned,
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            servers = sorted(set(self._limiters.keys()) | set(self._breakers.keys()))
            return {
                "roles": self.rbac.roles(),
                "servers": {
                    srv: {
                        "rate_limiter": self._limiters[srv].snapshot() if srv in self._limiters else None,
                        "circuit_breaker": self._breakers[srv].snapshot() if srv in self._breakers else None,
                    }
                    for srv in servers
                },
                "audit": self.audit_log.summary(),
            }
