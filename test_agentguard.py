import json
import os
import tempfile
import unittest

from agentguard import AgentGuard, ApprovalDeniedError, VerificationError


class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self.tmp_dir.name, "audit.jsonl")

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_basic_spend_and_total_caps(self):
        guard = AgentGuard(max_spend=20.0, max_total_spend=35.0, log_file=self.log_path)
        self.assertTrue(guard.check_action("search(q='a')", amount=15.0))
        self.assertFalse(guard.check_action("search(q='b')", amount=25.0))
        self.assertTrue(guard.check_action("search(q='c')", amount=15.0))
        self.assertFalse(guard.check_action("search(q='d')", amount=10.0))

    def test_allowed_tools_and_blocked_words(self):
        guard = AgentGuard(allowed_tools=["read_file"], log_file=self.log_path)
        self.assertTrue(guard.check_action("read_file(path='a.txt')", amount=0))
        self.assertFalse(guard.check_action("write_file(path='a.txt')", amount=0))
        self.assertFalse(guard.check_action("read_file(path='rm -rf /')", amount=0))

    def test_idempotency_window_blocks_duplicates(self):
        guard = AgentGuard(idempotency_window=300, log_file=self.log_path)
        self.assertTrue(guard.check_action("charge(id=1)", amount=10.0, idempotency_key="k1"))
        self.assertFalse(guard.check_action("charge(id=1)", amount=10.0, idempotency_key="k1"))

    def test_approval_callback_enforced(self):
        guard = AgentGuard(
            require_approval_for=["wire_transfer"],
            approval_callback=lambda action, amt: amt <= 10.0,
            log_file=self.log_path,
        )
        self.assertTrue(guard.check_action("wire_transfer(to='bob')", amount=5.0))
        with self.assertRaises(ApprovalDeniedError):
            guard.check_action("wire_transfer(to='bob')", amount=50.0)

    def test_dry_run_mode(self):
        guard = AgentGuard(dry_run=True, log_file=self.log_path)
        self.assertTrue(guard.check_action("charge(id=1)", amount=12.5))
        summary = guard.get_dry_run_summary()
        self.assertEqual(summary["total_planned_actions"], 1)
        self.assertEqual(summary["estimated_total_cost"], 12.5)
        self.assertEqual(guard.total_spent, 0.0)

    def test_protect_decorator_and_verification(self):
        guard = AgentGuard(log_file=self.log_path)

        @guard.protect(cost=5.0, verify_fn=lambda res: res.get("ok") is True)
        def run_job(ok=True):
            return {"ok": ok}

        self.assertEqual(run_job(ok=True), {"ok": True})
        with self.assertRaises(VerificationError):
            run_job(ok=False)

    def test_timeout_logs_ambiguous_outcome_and_pins_on_restart(self):
        guard = AgentGuard(log_file=self.log_path, persist_state=True)

        @guard.protect(cost=15.0, idempotency_key_fn=lambda x: f"tx_{x}")
        def pay(x):
            raise TimeoutError("gateway timeout")

        with self.assertRaises(TimeoutError):
            pay("42")

        with open(self.log_path, "r", encoding="utf-8") as f:
            events = [json.loads(line)["event"] for line in f if line.strip()]
        self.assertIn("EXECUTION_TIMEOUT", events)

        guard_restarted = AgentGuard(log_file=self.log_path, persist_state=True)
        self.assertIn("tx_42", guard_restarted.unresolved_attempts)
        self.assertFalse(guard_restarted.check_action("pay('42')", amount=15.0, idempotency_key="tx_42"))

    def test_reconcile_fn_on_startup(self):
        guard = AgentGuard(log_file=self.log_path, persist_state=True)

        @guard.protect(cost=20.0, idempotency_key_fn=lambda x: f"ord_{x}")
        def order(x):
            raise TimeoutError("timeout")

        with self.assertRaises(TimeoutError):
            order("7")

        guard2 = AgentGuard(
            log_file=self.log_path,
            persist_state=True,
            reconcile_fn=lambda k, rec: False,
        )
        self.assertEqual(guard2.total_spent, 0.0)
        self.assertEqual(guard2.unresolved_attempts, {})

    def test_siem_correlation_and_delegation_fields_on_every_line(self):
        guard = AgentGuard(
            log_file=self.log_path,
            delegated_by="user:alice@acme.io",
            authorized_scope="billing:refunds<=50",
            agent_id="support-bot-02",
            session_id="sess_test_01",
            trace_id="tr_test_01",
        )
        self.assertTrue(guard.check_action("charge_card(id=1)", amount=10.0, idempotency_key="k_siem_1"))
        self.assertFalse(guard.check_action("charge_card(id=1)", amount=10.0, idempotency_key="k_siem_1"))

        with open(self.log_path, "r", encoding="utf-8") as f:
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
        guard = AgentGuard(log_file=self.log_path, persist_state=True)

        @guard.protect(cost=25.0, idempotency_key_fn=lambda x: f"pay_{x}")
        def charge(x):
            raise TimeoutError("gateway timeout")

        with self.assertRaises(TimeoutError):
            charge("99")

        guard.kill("SOC anomaly")
        with self.assertRaises(PermissionError):
            charge("100")

        guard2 = AgentGuard(
            log_file=self.log_path,
            persist_state=True,
            reconcile_fn=lambda k, rec: (True, "stripe_ch_777"),
        )
        self.assertEqual(guard2.unresolved_attempts, {})

        with open(self.log_path, "r", encoding="utf-8") as f:
            events = [json.loads(line) for line in f if line.strip()]

        rec_events = [e for e in events if e["event"] == "RECONCILED"]
        self.assertEqual(len(rec_events), 1)
        self.assertEqual(rec_events[0]["settlement_ref"], "stripe_ch_777")
        self.assertEqual(rec_events[0]["outcome"], "settled")
        self.assertTrue(rec_events[0]["attempt_id"].startswith("att_"))

    def test_per_tool_limits(self):
        guard = AgentGuard(max_total_spend=500.0, tool_limits={"charge_card": 30.0}, log_file=self.log_path)
        self.assertTrue(guard.check_action("charge_card(amount=20)", amount=20.0))
        self.assertFalse(guard.check_action("charge_card(amount=15)", amount=15.0))
        self.assertTrue(guard.check_action("search_docs(q='hello')", amount=5.0))


if __name__ == "__main__":
    unittest.main()
