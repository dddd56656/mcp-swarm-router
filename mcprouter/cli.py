"""Command-line interface for mcp-swarm-router (demo, proxy-stdio, replay, serve)."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .cassette import (
    CassetteRecorder,
    CassetteReplayer,
    replay_compare,
    verify_cassette,
)
from .gateway import create_demo_gateway, load_gateway_from_config
from .policy import AuditLog, CircuitBreaker, PolicyEngine, TokenBucket
from .protocol import ERR_FORBIDDEN, ERR_LIMIT_OR_UNAVAILABLE, canonical_json
from .server import serve_inspector


def _run_demo(args: argparse.Namespace) -> int:
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    if args.cassette:
        cassette_path = Path(args.cassette)
    else:
        tmp_dir = tempfile.TemporaryDirectory(prefix="mcprouter-demo-")
        cassette_path = Path(tmp_dir.name) / "demo.cassette.jsonl"

    synthetic_inbound_secret = "sk-demo-inbound-9988776655443322"
    synthetic_outbound_email = "alice.zhang@example.com"
    synthetic_outbound_phone = "13812345678"
    synthetic_outbound_token = "sk-demo-9f8e7d6c5b4a3210"
    synthetic_outbound_id = "110101199001011234"
    synthetic_bearer = "demoTokenValue1234567890abcd"

    recorder = CassetteRecorder(path=cassette_path, metadata={"scenario": "cli-demo"})
    audit_log = AuditLog()
    policy = PolicyEngine(audit_log=audit_log)

    t0 = time.perf_counter()
    # 1. Main real multi-subprocess federation gateway (3 OS subprocesses!)
    with create_demo_gateway(
        mode="subprocess",
        ops_fail_count=2,
        ops_failure_threshold=2,
        ops_recovery_timeout_s=0.25,
        math_rate=100.0,
        math_burst=3.0,
        recorder=recorder,
        policy=policy,
    ) as gw:
        conn_summary = gw.connect_all()
        tool_count = len(gw.get_registry("admin"))

        # 2. Cross-server calls + RBAC checks
        r_add = gw.invoke("math.add", {"a": 19, "b": 23}, role="viewer")
        r_deny_deploy = gw.invoke(
            "ops.deploy",
            {"service": "core", "version": "v3.0.0", "token": "sk-demo-blocked111122223333"},
            role="viewer",
        )
        r_deny_del = gw.invoke("notes.delete", {"id": "arch-202"}, role="operator")

        # 3. Bidirectional PII scrubbing
        r_note_get = gw.invoke("notes.get", {"id": "oncall-101"}, role="viewer")
        r_logs = gw.invoke("ops.logs", {"service": "core"}, role="developer")
        r_note_write = gw.invoke(
            "notes.write",
            {
                "id": "demo-sec",
                "title": "Incident Secret",
                "content": f"Escalation key {synthetic_inbound_secret} mail bob@example.com",
            },
            role="developer",
        )

        # 4. Rate limit enforcement on math (fresh tight bucket burst=2 -> 3rd rejected with -32001)
        rate_codes: list[int | None] = []
        gw.policy.configure_server(
            "math",
            rate_limit=TokenBucket(rate_per_sec=0.5, burst=2.0),
            circuit_breaker=CircuitBreaker(failure_threshold=3, recovery_timeout_s=1.0),
        )
        for _ in range(3):
            rr = gw.invoke("math.multiply", {"a": 6, "b": 7}, role="viewer")
            rate_codes.append(rr.get("error", {}).get("code") if "error" in rr else None)
        rate_limited = rate_codes.count(ERR_LIMIT_OR_UNAVAILABLE)

        # 5. Circuit breaker CLOSED -> OPEN -> HALF_OPEN -> CLOSED across real ops subprocess
        r_f1 = gw.invoke("ops.restart", {"service": "core"}, role="operator")
        r_f2 = gw.invoke("ops.restart", {"service": "core"}, role="operator")
        r_open_fastfail = gw.invoke("ops.restart", {"service": "core"}, role="operator")
        open_fastfail_code = r_open_fastfail.get("error", {}).get("code")
        time.sleep(0.30)
        r_recovered = gw.invoke("ops.restart", {"service": "core"}, role="operator")
        cb_transitions = gw.policy.get_breaker("ops").snapshot()["transitions"]
        cb_states: list[str] = (
            [cb_transitions[0]["from"], *[t["to"] for t in cb_transitions]]
            if cb_transitions
            else [gw.policy.get_breaker("ops").snapshot()["state"]]
        )

        # Baseline ops.status call for schema drift check
        r_status = gw.invoke("ops.status", {"service": "core"}, role="viewer")
        assert "result" in r_status

    # Verify zero raw secret leakage in audit log & cassette JSONL
    audit_blob = canonical_json(audit_log.recent(limit=200))
    cassette_blob = cassette_path.read_text(encoding="utf-8")
    secrets_checked = [
        synthetic_inbound_secret,
        synthetic_outbound_email,
        synthetic_outbound_phone,
        synthetic_outbound_token,
        synthetic_outbound_id,
        synthetic_bearer,
    ]
    leaked_audit = [s for s in secrets_checked if s in audit_blob]
    leaked_cassette = [s for s in secrets_checked if s in cassette_blob]

    # 6. Cassette integrity verification + offline deterministic replay (zero subprocesses!)
    integrity = verify_cassette(cassette_path)
    replayer = CassetteReplayer.from_file(cassette_path, verify=True)
    offline_gw = create_demo_gateway(mode="inproc")
    offline_gw.load_replay_tools(replayer)
    offline_entries = integrity["entries"]
    parity_report = replay_compare(
        offline_entries,
        lambda _role, tool, r_args: (
            (lambda m: (m.response, m.is_error, m.error_code))(replayer.match(tool, r_args))
        ),
    )
    offline_gw.close()

    # 7. Real subprocess schema drift detection (FLAKY_DRIFT=1)
    baseline_status_entries = [e for e in offline_entries if e["tool"] == "ops.status"]
    with create_demo_gateway(mode="subprocess", ops_drift=True) as drifted_gw:
        drifted_gw.connect_all()
        drift_report = replay_compare(
            baseline_status_entries,
            lambda role, tool, r_args: (
                (lambda env: (env.get("result"), "error" in env, env.get("error", {}).get("code")))(
                    drifted_gw.invoke(tool, r_args, role=role)
                )
            ),
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    metrics: dict[str, Any] = {
        "servers_connected": len(conn_summary),
        "server_namespaces": sorted(conn_summary.keys()),
        "federated_tools": tool_count,
        "math_add_result": r_add["result"]["structuredContent"]["result"],
        "rbac_denies": {
            "viewer_ops_deploy_code": r_deny_deploy["error"]["code"],
            "operator_notes_delete_code": r_deny_del["error"]["code"],
            "expected_code": ERR_FORBIDDEN,
        },
        "pii_scrubbing": {
            "total_redactions": audit_log.summary()["total_redactions"],
            "by_category": audit_log.summary()["redactions_by_category"],
            "inbound_scrubbed_in_downstream": "[REDACTED:api_key]" in r_note_write["result"]["structuredContent"]["note"]["content"],
            "outbound_note_scrubbed": synthetic_outbound_token not in canonical_json(r_note_get),
            "outbound_logs_scrubbed": synthetic_bearer not in canonical_json(r_logs),
            "raw_leaks_in_audit": len(leaked_audit),
            "raw_leaks_in_cassette": len(leaked_cassette),
        },
        "rate_limit": {
            "rejected_calls": rate_limited,
            "codes": rate_codes,
        },
        "circuit_breaker": {
            "states_observed": cb_states,
            "fail1_code": r_f1.get("error", {}).get("code"),
            "fail2_code": r_f2.get("error", {}).get("code"),
            "open_fastfail_code": open_fastfail_code,
            "recovered_after_cooldown": "result" in r_recovered,
        },
        "cassette": {
            "cassette_id": integrity["cassette_id"],
            "entries_recorded": integrity["entry_count"],
            "chain_valid": integrity["valid"],
            "head_hash_prefix": integrity["head_hash"][:16],
            "offline_replay_parity": f"{parity_report['parity_ok']}/{parity_report['total']}",
        },
        "schema_drift": {
            "detected": drift_report["drift_count"] > 0,
            "breaking": drift_report["has_breaking_drift"],
            "diff_count": sum(len(i["drift"]["diffs"]) for i in drift_report["items"]),
            "diffs": drift_report["items"][0]["drift"]["diffs"] if drift_report["items"] else [],
        },
        "elapsed_ms": elapsed_ms,
    }

    if tmp_dir is not None:
        tmp_dir.cleanup()

    if args.json:
        print(json.dumps(metrics, ensure_ascii=False, indent=2))
    elif not args.quiet:
        print("mcp-swarm-router — End-to-End Multi-Subprocess Demo")
        print("=" * 56)
        print(f"Federated servers : {metrics['servers_connected']} ({', '.join(metrics['server_namespaces'])})")
        print(f"Federated tools   : {metrics['federated_tools']} (namespaced)")
        print(f"math.add(19, 23)  : {metrics['math_add_result']}")
        print(f"RBAC denies       : viewer->ops.deploy={metrics['rbac_denies']['viewer_ops_deploy_code']}, operator->notes.delete={metrics['rbac_denies']['operator_notes_delete_code']}")
        print(f"PII redactions    : {metrics['pii_scrubbing']['total_redactions']} ({metrics['pii_scrubbing']['by_category']})")
        print(f"Raw secret leaks  : audit={metrics['pii_scrubbing']['raw_leaks_in_audit']}, cassette={metrics['pii_scrubbing']['raw_leaks_in_cassette']}")
        print(f"Rate limit rejects: {metrics['rate_limit']['rejected_calls']} (codes={metrics['rate_limit']['codes']})")
        print(f"Circuit breaker   : {' -> '.join(metrics['circuit_breaker']['states_observed'])} (fastfail={open_fastfail_code})")
        print(f"Cassette chain    : valid={integrity['valid']} entries={integrity['entry_count']} head={integrity['head_hash'][:16]}...")
        print(f"Offline replay    : parity={metrics['cassette']['offline_replay_parity']}")
        print(f"Schema drift      : breaking={metrics['schema_drift']['breaking']} diffs={metrics['schema_drift']['diff_count']}")
        print(f"Elapsed           : {elapsed_ms} ms")

    ok = (
        metrics["servers_connected"] == 3
        and metrics["rbac_denies"]["viewer_ops_deploy_code"] == ERR_FORBIDDEN
        and metrics["rbac_denies"]["operator_notes_delete_code"] == ERR_FORBIDDEN
        and metrics["pii_scrubbing"]["inbound_scrubbed_in_downstream"]
        and metrics["pii_scrubbing"]["raw_leaks_in_audit"] == 0
        and metrics["pii_scrubbing"]["raw_leaks_in_cassette"] == 0
        and metrics["rate_limit"]["rejected_calls"] >= 1
        and metrics["circuit_breaker"]["open_fastfail_code"] == ERR_LIMIT_OR_UNAVAILABLE
        and metrics["circuit_breaker"]["recovered_after_cooldown"]
        and metrics["cassette"]["chain_valid"]
        and parity_report["parity_ok"] == parity_report["total"]
        and metrics["schema_drift"]["breaking"]
    )
    return 0 if ok else 1


def _run_proxy_stdio(args: argparse.Namespace) -> int:
    recorder = CassetteRecorder(path=args.cassette, metadata={"mode": "proxy-stdio"}) if args.cassette else None
    if args.config:
        gw = load_gateway_from_config(args.config, recorder=recorder, audit_log_path=args.audit_log)
    else:
        audit = AuditLog(file_path=args.audit_log) if args.audit_log else None
        policy = PolicyEngine(audit_log=audit)
        gw = create_demo_gateway(mode="subprocess", recorder=recorder, policy=policy)
    try:
        gw.connect_all()
        gw.serve_stdio(role=args.role)
    finally:
        gw.close()
    return 0


def _run_replay(args: argparse.Namespace) -> int:
    report = verify_cassette(args.cassette)
    if not report["valid"]:
        print(json.dumps({"valid": False, "errors": report["errors"]}, ensure_ascii=False, indent=2))
        return 2

    if args.verify_only:
        out = {
            "valid": True,
            "cassette_id": report["cassette_id"],
            "entry_count": report["entry_count"],
            "head_hash": report["head_hash"],
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    replayer = CassetteReplayer.from_file(args.cassette, verify=True)
    if args.compare_demo or args.drift_demo:
        with create_demo_gateway(mode="subprocess", ops_drift=bool(args.drift_demo)) as gw:
            gw.connect_all()
            cmp_report = replay_compare(
                report["entries"],
                lambda role, tool, r_args: (
                    (lambda env: (env.get("result"), "error" in env, env.get("error", {}).get("code")))(
                        gw.invoke(tool, r_args, role=role)
                    )
                ),
            )
    else:
        cmp_report = replay_compare(
            report["entries"],
            lambda _role, tool, r_args: (
                (lambda m: (m.response, m.is_error, m.error_code))(replayer.match(tool, r_args))
            ),
        )
    cmp_report["valid"] = True
    cmp_report["cassette_id"] = report["cassette_id"]
    cmp_report["head_hash"] = report["head_hash"]
    print(json.dumps(cmp_report, ensure_ascii=False, indent=2))
    return 1 if cmp_report["has_breaking_drift"] else 0


def _run_serve(args: argparse.Namespace) -> int:
    recorder = CassetteRecorder(path=args.cassette, metadata={"mode": "inspector"}) if args.cassette else CassetteRecorder(metadata={"mode": "inspector"})
    if args.config:
        gw = load_gateway_from_config(args.config, recorder=recorder)
    else:
        gw = create_demo_gateway(
            mode="subprocess",
            ops_failure_threshold=2,
            ops_recovery_timeout_s=3.0,
            recorder=recorder,
        )
    try:
        gw.connect_all()
        serve_inspector(
            gw,
            host=args.host,
            port=args.port,
            open_browser=not args.no_browser,
            seed_demo=not bool(args.config),
        )
    finally:
        gw.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-swarm-router",
        description="Zero-dependency MCP federation gateway, RBAC proxy & cassette replay debugger.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run live multi-subprocess federation, RBAC, PII, breaker & cassette demo.")
    p_demo.add_argument("--cassette", help="Optional output path for the recorded JSONL cassette.")
    p_demo.add_argument("--json", action="store_true", help="Print metrics as JSON.")
    p_demo.add_argument("--quiet", action="store_true", help="Suppress human-readable output.")
    p_demo.set_defaults(func=_run_demo)

    p_proxy = sub.add_parser("proxy-stdio", help="Expose unified federated MCP gateway over stdio JSON-RPC 2.0.")
    p_proxy.add_argument("--config", help="JSON config file specifying downstream stdio MCP servers & RBAC.")
    p_proxy.add_argument("--demo-servers", action="store_true", help="Connect built-in calc/notes/ops demo servers.")
    p_proxy.add_argument("--role", default="admin", help="Default caller RBAC role (default: admin).")
    p_proxy.add_argument("--cassette", help="Optional JSONL cassette path to record traffic.")
    p_proxy.add_argument("--audit-log", help="Optional JSONL file path for scrubbed audit logs.")
    p_proxy.set_defaults(func=_run_proxy_stdio)

    p_replay = sub.add_parser("replay", help="Verify hash chain and replay/diff a recorded JSONL cassette.")
    p_replay.add_argument("--cassette", required=True, help="Path to JSONL cassette file.")
    p_replay.add_argument("--verify-only", action="store_true", help="Only verify hash-chain integrity.")
    p_replay.add_argument("--compare-demo", action="store_true", help="Compare cassette against live demo servers.")
    p_replay.add_argument("--drift-demo", action="store_true", help="Compare cassette against drifted demo ops server.")
    p_replay.set_defaults(func=_run_replay)

    p_serve = sub.add_parser("serve", help="Start the zero-CDN interactive MCP Traffic Inspector UI.")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_serve.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765).")
    p_serve.add_argument("--config", help="Optional JSON config file for custom downstream servers.")
    p_serve.add_argument("--cassette", help="Optional cassette output path.")
    p_serve.add_argument("--no-browser", action="store_true", help="Do not auto-open browser.")
    p_serve.set_defaults(func=_run_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
