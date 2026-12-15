import json
import os
import unittest
from agentguard import AgentGuard, ApprovalDeniedError, VerificationError


class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.log_file = "test_audit_suite.jsonl"
        if os.path.exists(self.log_file):
            os.remove(self.log_file)

    def tearDown(self):
        if os.path.exists(self.log_file):
            os.remove(self.log_file)

    def test_spend_limits_and_allowlist(self):
        guard = AgentGuard(
            max_spend=20.0,
            max_total_spend=35.0,
            allowed_tools=["search", "pay"],
            log_file=self.log_file,
        )
        self.assertTrue(guard.check_action("search(q='a')", amount=15.0))
        self.assertFalse(guard.check_action("pay(amt=25)", amount=25.0))
        self.assertTrue(guard.check_action("pay(amt=20)", amount=20.0))
        self.assertFalse(guard.check_action("search(q='b')", amount=5.0))
        self.assertFalse(guard.check_action("delete_user(id=1)", amount=0.0))

    def test_blocked_keywords_and_consecutive_repeats(self):
        guard = AgentGuard(max_consecutive_repeats=3, log_file=self.log_file)
        self.assertFalse(guard.check_action("run('rm -rf /')", amount=0.0))
        self.assertTrue(guard.check_action("ping()", amount=0.0))
        self.assertTrue(guard.check_action("ping()", amount=0.0))
        self.assertTrue(guard.check_action("ping()", amount=0.0))
        self.assertFalse(guard.check_action("ping()", amount=0.0))

    def test_idempotency_window_and_approval_gate(self):
        guard = AgentGuard(
            idempotency_window=60,
            require_approval_for=["wire_transfer"],
            approval_callback=lambda action, amt: amt <= 10.0,
            log_file=self.log_file,
        )
        self.assertTrue(guard.check_action("charge(id=1)", amount=5.0, idempotency_key="idem_1"))
        self.assertFalse(guard.check_action("charge(id=1)", amount=5.0, idempotency_key="idem_1"))
        self.assertTrue(guard.check_action("wire_transfer(to='bob')", amount=10.0))
        with self.assertRaises(ApprovalDeniedError):
            guard.check_action("wire_transfer(to='bob')", amount=50.0)

    def test_dry_run_mode(self):
        guard = AgentGuard(dry_run=True, log_file=self.log_file)
        self.assertTrue(guard.check_action("charge(id=9)", amount=12.5))
        self.assertEqual(guard.total_spent, 0.0)
        summary = guard.get_dry_run_summary()
        self.assertEqual(summary["total_planned_actions"], 1)
        self.assertEqual(summary["estimated_total_cost"], 12.5)

    def test_protect_decorator_and_verification(self):
        guard = AgentGuard(max_spend=50.0, log_file=self.log_file)

        @guard.protect(cost=10.0, verify_fn=lambda res: res.get("ok") is True)
        def good_tool(x):
            return {"ok": True, "x": x}

        @guard.protect(cost=10.0, verify_fn=lambda res: res.get("ok") is True)
        def bad_tool(x):
            return {"ok": False, "x": x}

        self.assertEqual(good_tool(1)["x"], 1)
        with self.assertRaises(VerificationError):
            bad_tool(2)

    def test_timeout_pins_inflight_until_reconciled(self):
        guard = AgentGuard(persist_state=True, log_file=self.log_file)

        @guard.protect(cost=15.0, idempotency_key_fn=lambda order_id: f"order_{order_id}")
        def slow_api(order_id):
            raise TimeoutError("socket timeout")

        with self.assertRaises(TimeoutError):
            slow_api("42")

        guard_restarted = AgentGuard(persist_state=True, log_file=self.log_file)
        self.assertIn("order_42", guard_restarted.unresolved_attempts)
        self.assertEqual(guard_restarted.total_spent, 15.0)
        with self.assertRaises(PermissionError):
            @guard_restarted.protect(cost=15.0, idempotency_key_fn=lambda order_id: f"order_{order_id}")
            def retry_api(order_id):
                return "ok"
            retry_api("42")

        guard_reconciled = AgentGuard(
            persist_state=True,
            log_file=self.log_file,
            reconcile_fn=lambda key, rec: False,
        )
        self.assertEqual(guard_reconciled.unresolved_attempts, {})
        self.assertEqual(guard_reconciled.total_spent, 0.0)

    def test_crash_mid_reconciliation_replays_idempotently_without_double_reserve(self):
        guard = AgentGuard(persist_state=True, log_file=self.log_file)

        @guard.protect(cost=25.0, idempotency_key_fn=lambda tx: f"tx_{tx}")
        def charge_upstream(tx):
            raise TimeoutError("upstream read timeout")

        with self.assertRaises(TimeoutError):
            charge_upstream("501")

        calls = []

        def flaky_flush_reconcile(key, rec):
            calls.append(key)
            if len(calls) == 1:
                raise RuntimeError("Simulated crash before RECONCILED flushes to disk")
            return (True, "stripe_ch_501")

        guard_boot_1 = AgentGuard(
            persist_state=True,
            log_file=self.log_file,
            reconcile_fn=flaky_flush_reconcile,
        )
        self.assertEqual(len(calls), 1)
        self.assertIn("tx_501", guard_boot_1.unresolved_attempts)
        self.assertEqual(guard_boot_1.total_spent, 25.0)

        guard_boot_2 = AgentGuard(
            persist_state=True,
            log_file=self.log_file,
            reconcile_fn=flaky_flush_reconcile,
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(guard_boot_2.unresolved_attempts, {})
        self.assertEqual(guard_boot_2.total_spent, 25.0)

        guard_boot_3 = AgentGuard(
            persist_state=True,
            log_file=self.log_file,
            reconcile_fn=flaky_flush_reconcile,
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(guard_boot_3.total_spent, 25.0)

        with open(self.log_file, "r") as f:
            events = [json.loads(line) for line in f if line.strip()]
        rec_events = [e for e in events if e["event"] == "RECONCILED"]
        self.assertEqual(len(rec_events), 1)
        self.assertEqual(rec_events[0]["settlement_ref"], "stripe_ch_501")

    def test_siem_correlation_and_delegation_fields_on_every_line(self):
        guard = AgentGuard(
            log_file=self.log_file,
            delegated_by="user:alice@acme.io",
            authorized_scope="billing:refunds<=50",
            agent_id="support-bot-02",
            session_id="sess_test_01",
            trace_id="tr_test_01",
        )
        self.assertTrue(guard.check_action("charge_card(id=1)", amount=10.0, idempotency_key="k_siem_1"))
        self.assertFalse(guard.check_action("charge_card(id=1)", amount=10.0, idempotency_key="k_siem_1"))

        with open(self.log_file, "r") as f:
            lines = [json.loads(line) for line in f if line.strip()]

        self.assertEqual(len(lines), 2)
        for rec in lines:
            self.assertEqual(rec["session_id"], "sess_test_01")
            self.assertEqual(rec["trace_id"], "tr_test_01")
            self.assertTrue(rec["attempt_id"].startswith("att_"))
            self.assertEqual(rec["delegated_by"], "user:alice@acme.io")
            self.assertEqual(rec["authorized_scope"], "billing:refunds<=50")
            self.assertEqual(rec["agent_id"], "support-bot-02")
            self.assertIn("outcome", rec)
            self.assertIn("severity", rec)

        self.assertNotEqual(lines[0]["attempt_id"], lines[1]["attempt_id"])
        self.assertEqual(lines[0]["outcome"], "success")
        self.assertEqual(lines[0]["severity"], "info")
        self.assertEqual(lines[1]["outcome"], "blocked")
        self.assertEqual(lines[1]["severity"], "warning")

    def test_kill_switch_and_reconcile_settlement_ref(self):
        guard = AgentGuard(log_file=self.log_file, persist_state=True)

        @guard.protect(cost=25.0, idempotency_key_fn=lambda x: f"pay_{x}")
        def charge(x):
            raise TimeoutError("gateway timeout")

        with self.assertRaises(TimeoutError):
            charge("99")

        guard.kill("SOC anomaly")
        with self.assertRaises(PermissionError):
            charge("100")

        guard2 = AgentGuard(
            log_file=self.log_file,
            persist_state=True,
            reconcile_fn=lambda k, rec: (True, "stripe_ch_777"),
        )
        self.assertEqual(guard2.unresolved_attempts, {})

        with open(self.log_file, "r") as f:
            events = [json.loads(line) for line in f if line.strip()]

        rec_events = [e for e in events if e["event"] == "RECONCILED"]
        self.assertEqual(len(rec_events), 1)
        self.assertEqual(rec_events[0]["settlement_ref"], "stripe_ch_777")
        self.assertEqual(rec_events[0]["outcome"], "settled")
        self.assertTrue(rec_events[0]["attempt_id"].startswith("att_"))

    def test_per_tool_limits(self):
        guard = AgentGuard(max_total_spend=500.0, tool_limits={"charge_card": 30.0}, log_file=self.log_file)
        self.assertTrue(guard.check_action("charge_card(amount=20)", amount=20.0))
        self.assertFalse(guard.check_action("charge_card(amount=15)", amount=15.0))
        self.assertTrue(guard.check_action("search_docs(q='hello')", amount=5.0))

    def test_openai_tool_call_helper(self):
        guard = AgentGuard(max_spend=10.0, log_file=self.log_file)
        tc = {"function": {"name": "web_search", "arguments": '{"query": "news"}'}}
        self.assertTrue(guard.guard_openai_tool_call(tc, cost_map={"web_search": 2.0}))


if __name__ == "__main__":
    unittest.main()
