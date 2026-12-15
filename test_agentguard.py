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
            allowed_tools=["fetch_data", "charge_card"],
            log_file=self.log_file,
        )
        self.assertTrue(guard.check_action("fetch_data(id=1)", amount=15.0))
        self.assertFalse(guard.check_action("charge_card(id=1)", amount=25.0))
        self.assertTrue(guard.check_action("charge_card(id=1)", amount=20.0))
        self.assertFalse(guard.check_action("fetch_data(id=2)", amount=5.0))
        self.assertFalse(guard.check_action("drop_table(users)", amount=0.0))

    def test_idempotency_and_loop_detection(self):
        guard = AgentGuard(
            idempotency_window=300,
            max_consecutive_repeats=3,
            log_file=self.log_file,
        )
        self.assertTrue(guard.check_action("send_email(1)", amount=1.0, idempotency_key="k1"))
        self.assertFalse(guard.check_action("send_email(1)", amount=1.0, idempotency_key="k1"))
        self.assertTrue(guard.check_action("search(1)", amount=0.0))
        self.assertTrue(guard.check_action("search(2)", amount=0.0))
        self.assertTrue(guard.check_action("search(3)", amount=0.0))
        self.assertFalse(guard.check_action("search(4)", amount=0.0))

    def test_approval_callback_and_verification(self):
        guard = AgentGuard(
            require_approval_for=["wire_transfer"],
            approval_callback=lambda action, amt: amt <= 10.0,
            log_file=self.log_file,
        )
        with self.assertRaises(ApprovalDeniedError):
            guard.check_action("wire_transfer(50)", amount=50.0)
        self.assertTrue(guard.check_action("wire_transfer(5)", amount=5.0))

        @guard.protect(cost=2.0, verify_fn=lambda res: res.get("ok") is True)
        def flaky_op():
            return {"ok": False}

        with self.assertRaises(VerificationError):
            flaky_op()

    def test_dry_run_mode(self):
        guard = AgentGuard(dry_run=True, log_file=self.log_file)
        self.assertTrue(guard.check_action("charge_card(10)", amount=10.0))
        self.assertEqual(guard.total_spent, 0.0)
        summary = guard.get_dry_run_summary()
        self.assertEqual(summary["total_planned_actions"], 1)
        self.assertEqual(summary["estimated_total_cost"], 10.0)

    def test_timeout_logs_ambiguous_outcome(self):
        guard = AgentGuard(log_file=self.log_file)

        @guard.protect(cost=15.0, idempotency_key_fn=lambda oid: f"order_{oid}")
        def pay_order(oid):
            raise TimeoutError("socket timed out")

        with self.assertRaises(TimeoutError):
            pay_order("123")

        with open(self.log_file, "r") as f:
            events = [json.loads(line)["event"] for line in f if line.strip()]
        self.assertIn("EXECUTION_TIMEOUT", events)

    def test_persist_state_and_reconcile_startup(self):
        guard1 = AgentGuard(log_file=self.log_file, persist_state=True)

        @guard1.protect(cost=30.0, idempotency_key_fn=lambda oid: f"inv_{oid}")
        def charge_invoice(oid):
            raise TimeoutError("timeout mid-flight")

        with self.assertRaises(TimeoutError):
            charge_invoice("55")

        guard2 = AgentGuard(
            log_file=self.log_file,
            persist_state=True,
            reconcile_fn=lambda key, rec: False,
        )
        self.assertEqual(guard2.total_spent, 0.0)
        self.assertEqual(guard2.unresolved_attempts, {})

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
        guard = AgentGuard(max_total_spend=500.0, tool_limits={"charge_card": 30.0})
        self.assertTrue(guard.check_action("charge_card(amount=20)", amount=20.0))
        self.assertFalse(guard.check_action("charge_card(amount=15)", amount=15.0))
        self.assertTrue(guard.check_action("search_docs(q='hello')", amount=5.0))

    def test_openai_tool_call_helper(self):
        guard = AgentGuard(max_spend=10.0, log_file=self.log_file)
        tc = {"function": {"name": "web_search", "arguments": '{"q": "test"}'}}
        self.assertTrue(guard.guard_openai_tool_call(tc, cost_map={"web_search": 2.0}))


if __name__ == "__main__":
    unittest.main()
