"""Comprehensive unittest + pytest-compatible test suite for mcp-swarm-router."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from mcprouter.cassette import (
    CassetteRecorder,
    CassetteReplayer,
    CassetteTamperError,
    classify_drift,
    replay_compare,
    verify_cassette,
)
from mcprouter.gateway import (
    InProcessTransport,
    MCPGateway,
    NamespaceCollisionError,
    ToolCollisionError,
    create_demo_gateway,
)
from mcprouter.policy import (
    AuditLog,
    CircuitBreaker,
    PIIScrubber,
    PolicyEngine,
    RBACPolicy,
    TokenBucket,
)
from mcprouter.protocol import (
    ERR_FORBIDDEN,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_LIMIT_OR_UNAVAILABLE,
    ERR_METHOD_NOT_FOUND,
    ERR_PARSE_ERROR,
    canonical_json,
    extract_trace_id,
    is_valid_traceparent,
)
from mcprouter.server import STATIC_DIR, create_inspector_server


class FakeClock:
    """Deterministic monotonic clock for rate-limiter & breaker unit tests."""

    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class ProtocolAndBOMTests(unittest.TestCase):
    def test_bom_and_jsonrpc_error_codes(self) -> None:
        with create_demo_gateway(mode="inproc") as gw:
            gw.connect_all()

            # BOM-prefixed initialize succeeds
            init_resp = gw.handle_raw_line(
                '\ufeff{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'
            )
            assert init_resp is not None
            self.assertEqual(init_resp["id"], 1)
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "mcp-swarm-router")

            # Notification returns None
            notif_resp = gw.handle_raw_line(
                '\ufeff{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
            )
            self.assertIsNone(notif_resp)

            # ping
            ping_resp = gw.handle_raw_line('{"jsonrpc":"2.0","id":2,"method":"ping"}')
            assert ping_resp is not None
            self.assertEqual(ping_resp["result"], {})

            # -32700 parse error
            parse_err = gw.handle_raw_line("\ufeff{not-json")
            assert parse_err is not None
            self.assertEqual(parse_err["error"]["code"], ERR_PARSE_ERROR)

            # -32600 invalid request
            inv_req = gw.handle_raw_line('{"jsonrpc":"1.0","id":3,"method":"ping"}')
            assert inv_req is not None
            self.assertEqual(inv_req["error"]["code"], ERR_INVALID_REQUEST)

            # -32601 unknown method & unknown tool
            unk_method = gw.handle_raw_line('{"jsonrpc":"2.0","id":4,"method":"resources/list"}')
            assert unk_method is not None
            self.assertEqual(unk_method["error"]["code"], ERR_METHOD_NOT_FOUND)

            unk_tool = gw.invoke("math.nonexistent", {}, role="admin")
            self.assertEqual(unk_tool["error"]["code"], ERR_METHOD_NOT_FOUND)

            # -32602 invalid params (arguments not an object & missing name)
            bad_args = gw.handle_raw_line(
                '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"math.add","arguments":[1,2]}}'
            )
            assert bad_args is not None
            self.assertEqual(bad_args["error"]["code"], ERR_INVALID_PARAMS)

            missing_name = gw.handle_raw_line(
                '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"arguments":{}}}'
            )
            assert missing_name is not None
            self.assertEqual(missing_name["error"]["code"], ERR_INVALID_PARAMS)

    def test_w3c_traceparent_propagation(self) -> None:
        incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        with create_demo_gateway(mode="inproc") as gw:
            gw.connect_all()
            resp = gw.invoke("math.add", {"a": 2, "b": 3}, role="viewer", traceparent=incoming)
            tp = resp["result"]["_meta"]["traceparent"]
            self.assertTrue(is_valid_traceparent(tp))
            self.assertEqual(extract_trace_id(tp), "4bf92f3577b34da6a3ce929d0e0e4736")
            self.assertNotEqual(tp, incoming)  # child span minted


class FederationAndCollisionTests(unittest.TestCase):
    def test_real_multi_subprocess_federation(self) -> None:
        with create_demo_gateway(mode="subprocess") as gw:
            summary = gw.connect_all()
            self.assertEqual(sorted(summary.keys()), ["math", "notes", "ops"])
            for info in summary.values():
                self.assertEqual(info["kind"], "stdio-subprocess")
                self.assertGreater(info["tool_count"], 0)

            reg = gw.get_registry("admin")
            names = {item["name"] for item in reg}
            self.assertTrue({"math.add", "math.stats", "notes.get", "notes.write", "ops.status", "ops.restart"}.issubset(names))

            # Verify all 3 separate subprocesses execute cleanly
            add_res = gw.invoke("math.add", {"a": 11, "b": 31}, role="viewer")
            self.assertEqual(add_res["result"]["structuredContent"]["result"], 42)

            list_res = gw.invoke("notes.list", {}, role="viewer")
            self.assertGreaterEqual(list_res["result"]["structuredContent"]["count"], 2)

            health_res = gw.invoke("ops.health", {}, role="viewer")
            self.assertTrue(health_res["result"]["structuredContent"]["ok"])

            # Verify real OS PIDs are distinct across the 3 downstream servers
            snap = gw.status_snapshot()
            pids = {snap["servers"][ns]["transport"]["pid"] for ns in ("math", "notes", "ops")}
            self.assertEqual(len(pids), 3)
            self.assertTrue(all(isinstance(pid, int) and pid > 0 for pid in pids))

    def test_namespace_and_tool_collision_detection(self) -> None:
        gw = MCPGateway()
        t1 = InProcessTransport(lambda _l: None, name="a")
        t2 = InProcessTransport(lambda _l: None, name="b")
        gw.register_server("math", t1)
        with self.assertRaises(NamespaceCollisionError):
            gw.register_server("math", t2)

        gw._register_tool_locked("math", {"name": "add", "description": "first"})
        with self.assertRaises(ToolCollisionError):
            gw._register_tool_locked("math", {"name": "add", "description": "duplicate"})


class RBACAndScrubbingTests(unittest.TestCase):
    def test_rbac_allow_deny_and_tools_list_filtering(self) -> None:
        with create_demo_gateway(mode="inproc") as gw:
            gw.connect_all()

            # viewer allowed math.add, denied ops.deploy & notes.write
            self.assertIn("result", gw.invoke("math.add", {"a": 1, "b": 2}, role="viewer"))
            d1 = gw.invoke("ops.deploy", {"service": "core", "version": "1.0"}, role="viewer")
            self.assertEqual(d1["error"]["code"], ERR_FORBIDDEN)
            d2 = gw.invoke("notes.write", {"title": "t", "content": "c"}, role="viewer")
            self.assertEqual(d2["error"]["code"], ERR_FORBIDDEN)

            # developer allowed notes.write & ops.logs, denied ops.deploy
            self.assertIn("result", gw.invoke("notes.write", {"title": "ok", "content": "hi"}, role="developer"))
            self.assertIn("result", gw.invoke("ops.logs", {"service": "core"}, role="developer"))
            d3 = gw.invoke("ops.deploy", {"service": "core", "version": "1.0"}, role="developer")
            self.assertEqual(d3["error"]["code"], ERR_FORBIDDEN)

            # operator allowed ops.deploy, denied notes.delete
            self.assertIn("result", gw.invoke("ops.deploy", {"service": "core", "version": "1.0"}, role="operator"))
            d4 = gw.invoke("notes.delete", {"id": "arch-202"}, role="operator")
            self.assertEqual(d4["error"]["code"], ERR_FORBIDDEN)

            # admin allowed notes.delete
            self.assertIn("result", gw.invoke("notes.delete", {"id": "arch-202"}, role="admin"))

            # unknown role denied
            d5 = gw.invoke("math.add", {"a": 1, "b": 1}, role="guest")
            self.assertEqual(d5["error"]["code"], ERR_FORBIDDEN)

            # Explicit deny always beats allow
            custom = RBACPolicy.from_dict({"qa": {"allow": ["ops.*"], "deny": ["ops.deploy"]}})
            self.assertTrue(custom.evaluate("qa", "ops.status").allowed)
            self.assertFalse(custom.evaluate("qa", "ops.deploy").allowed)

            # tools/list filters by caller role
            viewer_list = gw.handle_message(
                {"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {"_meta": {"role": "viewer"}}}
            )
            assert viewer_list is not None
            viewer_names = {t["name"] for t in viewer_list["result"]["tools"]}
            self.assertIn("math.add", viewer_names)
            self.assertNotIn("ops.deploy", viewer_names)
            self.assertNotIn("notes.delete", viewer_names)

    def test_bidirectional_pii_scrubbing_zero_raw_leaks(self) -> None:
        inbound_api_key = "sk-demo-inbound-1122334455667788"
        inbound_ssn = "123-45-6789"
        inbound_card = "4111 1111 1111 1111"
        outbound_email = "alice.zhang@example.com"
        outbound_phone = "13812345678"
        outbound_token = "sk-demo-9f8e7d6c5b4a3210"
        outbound_cn_id = "110101199001011234"
        outbound_bearer = "demoTokenValue1234567890abcd"

        with tempfile.TemporaryDirectory() as td:
            cas_path = Path(td) / "scrub.cassette.jsonl"
            audit_path = Path(td) / "scrub.audit.jsonl"
            recorder = CassetteRecorder(path=cas_path)
            audit = AuditLog(file_path=audit_path)
            policy = PolicyEngine(audit_log=audit)

            with create_demo_gateway(mode="subprocess", recorder=recorder, policy=policy) as gw:
                gw.connect_all()

                # Inbound scrubbing BEFORE reaching downstream subprocess
                write_res = gw.invoke(
                    "notes.write",
                    {
                        "id": "sec-1",
                        "title": "Secret",
                        "content": f"key={inbound_api_key} ssn={inbound_ssn} card={inbound_card}",
                    },
                    role="developer",
                )
                stored_content = write_res["result"]["structuredContent"]["note"]["content"]
                self.assertNotIn(inbound_api_key, stored_content)
                self.assertNotIn(inbound_ssn, stored_content)
                self.assertNotIn(inbound_card, stored_content)
                self.assertIn("[REDACTED:api_key]", stored_content)
                self.assertIn("[REDACTED:ssn]", stored_content)
                self.assertIn("[REDACTED:credit_card]", stored_content)

                # Outbound scrubbing on pre-seeded note and logs
                get_res = gw.invoke("notes.get", {"id": "oncall-101"}, role="viewer")
                get_blob = canonical_json(get_res)
                for secret in (outbound_email, outbound_phone, outbound_token, outbound_cn_id):
                    self.assertNotIn(secret, get_blob)

                logs_res = gw.invoke("ops.logs", {"service": "core"}, role="developer")
                logs_blob = canonical_json(logs_res)
                self.assertNotIn(outbound_bearer, logs_blob)

            # Audit log and cassette JSONL must contain ZERO raw secrets
            audit_disk = audit_path.read_text(encoding="utf-8")
            cas_disk = cas_path.read_text(encoding="utf-8")
            all_secrets = [
                inbound_api_key,
                inbound_ssn,
                inbound_card,
                outbound_email,
                outbound_phone,
                outbound_token,
                outbound_cn_id,
                outbound_bearer,
            ]
            for secret in all_secrets:
                self.assertNotIn(secret, audit_disk, f"Leaked into audit log: {secret}")
                self.assertNotIn(secret, cas_disk, f"Leaked into cassette: {secret}")

    def test_luhn_avoids_false_positive_numbers_and_pem_scrubbed(self) -> None:
        scrubber = PIIScrubber()
        non_card = "1234567890123456"  # invalid Luhn
        cleaned, findings = scrubber.scrub_string(f"id={non_card}", direction="preview")
        self.assertIn(non_card, cleaned)
        self.assertEqual(findings, [])

        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
        cleaned_pem, pem_findings = scrubber.scrub_string(pem, direction="preview")
        self.assertEqual(cleaned_pem, "[REDACTED:private_key]")
        self.assertEqual(pem_findings[0].category, "private_key")


class ResilienceTests(unittest.TestCase):
    def test_rate_limiter_token_bucket(self) -> None:
        clock = FakeClock()
        bucket = TokenBucket(rate_per_sec=2.0, burst=2.0, clock=clock)
        with create_demo_gateway(mode="inproc") as gw:
            gw.connect_all()
            gw.policy.configure_server("math", rate_limit=bucket)

            r1 = gw.invoke("math.add", {"a": 1, "b": 1}, role="viewer")
            r2 = gw.invoke("math.add", {"a": 1, "b": 2}, role="viewer")
            r3 = gw.invoke("math.add", {"a": 1, "b": 3}, role="viewer")
            self.assertIn("result", r1)
            self.assertIn("result", r2)
            self.assertEqual(r3["error"]["code"], ERR_LIMIT_OR_UNAVAILABLE)
            self.assertEqual(r3["error"]["data"]["reason"], "rate_limited")

            clock.advance(0.6)  # refills > 1 token
            r4 = gw.invoke("math.add", {"a": 2, "b": 2}, role="viewer")
            self.assertIn("result", r4)

    def test_circuit_breaker_unit_transitions(self) -> None:
        clock = FakeClock()
        cb = CircuitBreaker(failure_threshold=2, recovery_timeout_s=5.0, clock=clock)
        self.assertEqual(cb.before_call()[0], True)
        self.assertEqual(cb.record_failure("e1"), "CLOSED")
        self.assertEqual(cb.record_failure("e2"), "OPEN")
        allowed, state, cooldown = cb.before_call()
        self.assertFalse(allowed)
        self.assertEqual(state, "OPEN")
        self.assertGreater(cooldown, 0)

        clock.advance(5.1)
        allowed, state, _ = cb.before_call()
        self.assertTrue(allowed)
        self.assertEqual(state, "HALF_OPEN")
        # Probe failure re-opens
        self.assertEqual(cb.record_failure("still bad"), "OPEN")
        # Next cooldown + success closes
        clock.advance(5.1)
        self.assertEqual(cb.before_call()[1], "HALF_OPEN")
        self.assertEqual(cb.record_success(), "CLOSED")

    def test_real_flaky_subprocess_breaker_lifecycle_and_timeout(self) -> None:
        with create_demo_gateway(
            mode="subprocess",
            ops_fail_count=2,
            ops_failure_threshold=2,
            ops_recovery_timeout_s=0.2,
        ) as gw:
            gw.connect_all()
            f1 = gw.invoke("ops.restart", {"service": "core"}, role="operator")
            self.assertIn("error", f1)
            self.assertEqual(gw.policy.get_breaker("ops").snapshot()["state"], "CLOSED")

            f2 = gw.invoke("ops.restart", {"service": "core"}, role="operator")
            self.assertIn("error", f2)
            self.assertEqual(gw.policy.get_breaker("ops").snapshot()["state"], "OPEN")

            # Fast-fail while OPEN (-32001)
            blocked = gw.invoke("ops.restart", {"service": "core"}, role="operator")
            self.assertEqual(blocked["error"]["code"], ERR_LIMIT_OR_UNAVAILABLE)
            self.assertEqual(blocked["error"]["data"]["reason"], "circuit_open")

            # After cooldown -> HALF_OPEN probe succeeds -> CLOSED
            time.sleep(0.25)
            recovered = gw.invoke("ops.restart", {"service": "core"}, role="operator")
            self.assertIn("result", recovered)
            self.assertTrue(recovered["result"]["structuredContent"]["restarted"])
            self.assertEqual(gw.policy.get_breaker("ops").snapshot()["state"], "CLOSED")

        # Real subprocess timeout guard
        with create_demo_gateway(mode="subprocess", ops_slow_ms=400, ops_timeout_s=0.08) as slow_gw:
            # connect_all uses server timeout_s; start with default then lower timeout after connect
            slow_gw._servers["ops"].timeout_s = 2.0
            slow_gw.connect_all()
            slow_gw._servers["ops"].timeout_s = 0.08
            timed_out = slow_gw.invoke("ops.health", {"delay_ms": 400}, role="viewer")
            self.assertEqual(timed_out["error"]["code"], ERR_LIMIT_OR_UNAVAILABLE)
            self.assertEqual(timed_out["error"]["data"]["reason"], "timeout")


class CassetteAndDriftTests(unittest.TestCase):
    def test_record_offline_replay_parity_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cas_path = Path(td) / "session.cassette.jsonl"
            recorder = CassetteRecorder(path=cas_path, metadata={"suite": "unit"})

            # Record real multi-subprocess calls
            with create_demo_gateway(mode="subprocess", recorder=recorder) as gw:
                gw.connect_all()
                live_add = gw.invoke("math.add", {"a": 10, "b": 15}, role="viewer")
                live_status = gw.invoke("ops.status", {"service": "core"}, role="viewer")
                live_note = gw.invoke("notes.get", {"id": "oncall-101"}, role="viewer")

            # Verify hash chain valid
            report = verify_cassette(cas_path)
            self.assertTrue(report["valid"])
            self.assertEqual(report["entry_count"], 3)

            # Offline replay with NO downstream subprocesses running!
            replayer = CassetteReplayer.from_file(cas_path, verify=True)
            offline_gw = MCPGateway()
            offline_gw.load_replay_tools(replayer)
            rep_add = offline_gw.invoke("math.add", {"a": 10, "b": 15}, role="viewer")
            rep_status = offline_gw.invoke("ops.status", {"service": "core"}, role="viewer")
            rep_note = offline_gw.invoke("notes.get", {"id": "oncall-101"}, role="viewer")

            self.assertTrue(rep_add["result"]["_meta"]["replayed"])
            self.assertEqual(
                rep_add["result"]["structuredContent"],
                live_add["result"]["structuredContent"],
            )
            self.assertEqual(
                rep_status["result"]["structuredContent"],
                live_status["result"]["structuredContent"],
            )
            self.assertEqual(
                rep_note["result"]["structuredContent"],
                live_note["result"]["structuredContent"],
            )

            # Tamper detection 1: modify a field inside entry 2
            orig_lines = cas_path.read_text(encoding="utf-8").splitlines()
            tampered_entry = json.loads(orig_lines[2])
            tampered_entry["latency_ms"] = 999.9
            tampered_lines = [orig_lines[0], orig_lines[1], canonical_json(tampered_entry), *orig_lines[3:]]
            tampered_path = Path(td) / "tampered.jsonl"
            tampered_path.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")
            with self.assertRaises(CassetteTamperError):
                CassetteReplayer.from_file(tampered_path, verify=True)
            self.assertFalse(verify_cassette(tampered_path)["valid"])

            # Tamper detection 2: delete middle entry
            deleted_path = Path(td) / "deleted.jsonl"
            deleted_path.write_text("\n".join([orig_lines[0], orig_lines[1], orig_lines[3]]) + "\n", encoding="utf-8")
            del_report = verify_cassette(deleted_path)
            self.assertFalse(del_report["valid"])
            self.assertTrue(any(e["reason"] in ("seq_mismatch", "chain_broken") for e in del_report["errors"]))

    def test_schema_drift_detector_catches_real_subprocess_drift(self) -> None:
        recorder = CassetteRecorder()
        with create_demo_gateway(mode="subprocess", ops_drift=False, recorder=recorder) as base_gw:
            base_gw.connect_all()
            base_gw.invoke("ops.status", {"service": "core"}, role="viewer")

        baseline_entries = recorder.snapshot()["entries"]
        with create_demo_gateway(mode="subprocess", ops_drift=True) as drifted_gw:
            drifted_gw.connect_all()
            cmp_report = replay_compare(
                baseline_entries,
                lambda role, tool, args: (
                    (lambda env: (env.get("result"), "error" in env, env.get("error", {}).get("code")))(
                        drifted_gw.invoke(tool, args, role=role)
                    )
                ),
            )

        self.assertEqual(cmp_report["drift_count"], 1)
        self.assertTrue(cmp_report["has_breaking_drift"])
        diffs = cmp_report["items"][0]["drift"]["diffs"]
        kinds = {(d["kind"], d["path"]) for d in diffs}
        self.assertIn(("removed_field", "$.region"), kinds)
        self.assertIn(("added_field", "$.zone"), kinds)
        self.assertIn(("type_changed", "$.uptime_s"), kinds)

        # Clean no-drift sanity check
        no_drift = classify_drift({"a": 1, "b": "x"}, {"a": 2, "b": "y"})
        self.assertFalse(no_drift["has_drift"])
        self.assertFalse(no_drift["breaking"])


class InspectorAndCLITests(unittest.TestCase):
    def test_http_inspector_endpoints_and_zero_cdn(self) -> None:
        html_path = STATIC_DIR / "index.html"
        html = html_path.read_text(encoding="utf-8")
        # Strict Zero-CDN check: no external http(s) URLs or remote assets
        self.assertIsNone(re.search(r"https?://", html), "Inspector UI must have zero external URLs/CDNs")
        self.assertNotIn("<script src=", html.lower())
        self.assertNotIn('<link rel="stylesheet"', html.lower())

        recorder = CassetteRecorder()
        with create_demo_gateway(mode="inproc", recorder=recorder) as gw:
            gw.connect_all()
            httpd = create_inspector_server(gw, host="127.0.0.1", port=0, seed_demo=True)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                def _get(path: str) -> tuple[int, str]:
                    with urllib.request.urlopen(base + path, timeout=5) as resp:
                        return resp.status, resp.read().decode("utf-8")

                def _post(path: str, payload: dict[str, object]) -> tuple[int, dict[str, object]]:
                    req = urllib.request.Request(
                        base + path,
                        data=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))

                st, body = _get("/")
                self.assertEqual(st, 200)
                self.assertIn("mcp-swarm-router", body)

                st, health_raw = _get("/api/health")
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(health_raw)["ok"])

                _, reg_raw = _get("/api/registry?role=viewer")
                reg = json.loads(reg_raw)
                tools_by_name = {t["name"]: t for t in reg["tools"]}
                self.assertTrue(tools_by_name["math.add"]["allowed"])
                self.assertFalse(tools_by_name["ops.deploy"]["allowed"])

                _, sim_deny = _post("/api/simulate", {"role": "viewer", "tool": "ops.deploy"})
                self.assertFalse(sim_deny["allowed"])
                self.assertEqual(sim_deny["http_status"], 403)
                self.assertEqual(sim_deny["rpc_code"], ERR_FORBIDDEN)

                _, inv_ok = _post("/api/invoke", {"role": "viewer", "tool": "math.add", "arguments": {"a": 5, "b": 8}})
                self.assertEqual(inv_ok["http_status"], 200)
                self.assertEqual(inv_ok["rpc"]["result"]["structuredContent"]["result"], 13)

                _, inv_deny = _post("/api/invoke", {"role": "viewer", "tool": "notes.delete", "arguments": {"id": "arch-202"}})
                self.assertEqual(inv_deny["http_status"], 403)

                _, preview = _post("/api/scrub-preview", {"payload": "email test@example.com key sk-demo-abcdef1234567890"})
                self.assertGreaterEqual(preview["finding_count"], 2)
                self.assertNotIn("test@example.com", preview["after"])

                _, replay_ok = _post("/api/cassette/replay", {"simulate_drift": False})
                self.assertTrue(replay_ok["valid"])
                self.assertEqual(replay_ok["parity_ok"], replay_ok["total"])

                _, replay_drift = _post("/api/cassette/replay", {"simulate_drift": True})
                self.assertTrue(replay_drift["has_breaking_drift"])

                _, audit_raw = _get("/api/audit?limit=20")
                audit = json.loads(audit_raw)
                self.assertGreater(audit["summary"]["total_events"], 0)
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=2)

    def test_proxy_stdio_subprocess_end_to_end_bom_safe(self) -> None:
        repo_root = str(Path(__file__).resolve().parent.parent)
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        proc = subprocess.Popen(
            [sys.executable, "-m", "mcprouter", "proxy-stdio", "--demo-servers", "--role", "viewer"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=repo_root,
            env=env,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            requests = [
                '\ufeff{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n',
                '{"jsonrpc":"2.0","method":"notifications/initialized"}\n',
                '{"jsonrpc":"2.0","id":2,"method":"ping"}\n',
                '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}\n',
                '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"math.add","arguments":{"a":9,"b":14}}}\n',
                '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ops.deploy","arguments":{"service":"core","version":"v1"}}}\n',
            ]
            for req in requests:
                proc.stdin.write(req)
            proc.stdin.flush()
            proc.stdin.close()

            raw_lines = [line.strip() for line in proc.stdout if line.strip()]
            proc.wait(timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr.read() if proc.stderr else "")
            replies = {json.loads(line)["id"]: json.loads(line) for line in raw_lines}
            self.assertEqual(sorted(replies.keys()), [1, 2, 3, 4, 5])
            self.assertEqual(replies[1]["result"]["serverInfo"]["name"], "mcp-swarm-router")
            self.assertEqual(replies[2]["result"], {})
            tool_names = {t["name"] for t in replies[3]["result"]["tools"]}
            self.assertIn("math.add", tool_names)
            self.assertNotIn("ops.deploy", tool_names)
            self.assertEqual(replies[4]["result"]["structuredContent"]["result"], 23)
            self.assertEqual(replies[5]["error"]["code"], ERR_FORBIDDEN)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream and not stream.closed:
                    stream.close()


if __name__ == "__main__":
    unittest.main()
