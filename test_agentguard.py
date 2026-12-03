import unittest
import os
from agentguard import AgentGuard, VerificationError

class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.test_log = "test_audit.log"
        self.guard = AgentGuard(
            max_spend=50,
            max_total_spend=100,
            max_spend_per_minute=15,
            max_calls_per_minute=20,
            max_consecutive_repeats=3,
            idempotency_window=300,
            custom_blocked=["cancel_all"],
            require_approval_for=["send_wire", "delete_user"],
            log_file=self.test_log
        )

    def tearDown(self):
        if os.path.exists(self.test_log):
            os.remove(self.test_log)

    def test_safe_action_allowed(self):
        self.assertTrue(self.guard.check_action("read_docs", amount=0))

    def test_strict_tool_allowlist(self):
        strict_guard = AgentGuard(allowed_tools=["read_docs", "search_kb"], log_file=self.test_log)
        self.assertTrue(strict_guard.check_action("read_docs('faq')", amount=0))
        self.assertFalse(strict_guard.check_action("run_shell('rm -rf')", amount=0))

    def test_dollar_velocity_cap_blocked(self):
        # 3 calls of $5 = $15 (hits max_spend_per_minute=15)
        self.assertTrue(self.guard.check_action("api_a", amount=5))
        self.assertTrue(self.guard.check_action("api_b", amount=5))
        self.assertTrue(self.guard.check_action("api_c", amount=5))
        # 4th call of $5 pushes 60-second velocity to $20 > $15 cap
        self.assertFalse(self.guard.check_action("api_d", amount=5))

    def test_dry_run_preview_mode(self):
        sim_guard = AgentGuard(max_spend=50, dry_run=True, log_file=self.test_log)
        executed = []

        @sim_guard.protect(cost=12)
        def send_invoice(client):
            executed.append(client)
            return "sent"

        res = send_invoice("Acme Corp")
        self.assertTrue(res["dry_run"])
        self.assertEqual(executed, [])
        summary = sim_guard.get_dry_run_summary()
        self.assertEqual(summary["projected_spend"], 12.0)

    def test_duplicate_action_blocked(self):
        self.assertTrue(self.guard.check_action("charge_card_user_1", amount=10))
        self.assertFalse(self.guard.check_action("charge_card_user_1", amount=10))

    def test_consecutive_loop_blocked_with_varying_args(self):
        self.assertTrue(self.guard.check_action("search_web('page 1')", amount=1))
        self.assertTrue(self.guard.check_action("search_web('page 2')", amount=1))
        self.assertTrue(self.guard.check_action("search_web('page 3')", amount=1))
        self.assertFalse(self.guard.check_action("search_web('page 4')", amount=1))

    def test_human_approval_denied_by_default(self):
        self.assertFalse(self.guard.check_action("send_wire_transfer(500)", amount=10))

    def test_human_approval_granted_via_callback(self):
        self.guard.approval_callback = lambda action, amount: True
        self.assertTrue(self.guard.check_action("send_wire_transfer(25)", amount=10))

    def test_overspend_blocked(self):
        self.assertFalse(self.guard.check_action("buy_servers", amount=60))

    def test_cumulative_session_spend_blocked(self):
        no_vel_guard = AgentGuard(max_spend=50, max_total_spend=100, log_file=self.test_log)
        self.assertTrue(no_vel_guard.check_action("api_call_1", amount=40))
        self.assertTrue(no_vel_guard.check_action("api_call_2", amount=40))
        self.assertFalse(no_vel_guard.check_action("api_call_3", amount=40))

    def test_two_phase_cost_reconciliation(self):
        self.assertTrue(self.guard.check_action("variable_api", amount=10))
        self.guard.record_actual_cost("variable_api", estimated_cost=10, actual_cost=3)
        self.assertAlmostEqual(self.guard.total_spent, 3.0)

    def test_dangerous_word_blocked(self):
        self.assertFalse(self.guard.check_action("delete_database", amount=0))

    def test_custom_blocked_word(self):
        self.assertFalse(self.guard.check_action("cancel_all_subscriptions", amount=0))

    def test_verify_after_act_decorator(self):
        @self.guard.protect(cost=10, verify_fn=lambda res: res.get("ok") is True)
        def flaky_tool():
            return {"ok": False}

        with self.assertRaises(VerificationError):
            flaky_tool()

    def test_openai_tool_call_guard(self):
        safe_call = {"function": {"name": "search_docs", "arguments": '{"query": "pricing"}'}}
        risky_call = {"function": {"name": "delete_database", "arguments": '{"table": "users"}'}}
        cost_map = {"search_docs": 1}

        self.assertTrue(self.guard.guard_openai_tool_call(safe_call, cost_map))
        self.assertFalse(self.guard.guard_openai_tool_call(risky_call, cost_map))
    def test_timeout_audit_lifecycle_logged(self):
        import json

        @self.guard.protect(cost=5.0)
        def slow_api_call(endpoint):
            raise TimeoutError("Upstream API timed out")

        with self.assertRaises(TimeoutError):
            slow_api_call("/v1/charge")

        with open(self.test_log, "r") as f:
            events = [json.loads(line)["event"] for line in f if line.strip()]

        self.assertIn("ATTEMPT_STARTED", events)
        self.assertIn("EXECUTION_TIMEOUT", events)

    def test_persist_state_hydrates_spend_on_restart(self):
        jsonl_guard = AgentGuard(max_spend=50, max_total_spend=100, log_file=self.test_log, log_format="jsonl")
        jsonl_guard.check_action("paid_search", amount=25.0)

        restarted_guard = AgentGuard(
            max_spend=50,
            max_total_spend=100,
            max_spend_per_minute=30,
            log_file=self.test_log,
            persist_state=True,
        )
        self.assertAlmostEqual(restarted_guard.total_spent, 25.0)
        self.assertFalse(restarted_guard.check_action("paid_search_2", amount=10.0))

    def test_delayed_settlement_metadata_logged(self):
        import json

        @self.guard.protect(
            cost=12.0,
            reversible_until="2026-12-10T00:00:00Z",
            settlement_ref="escrow_tx_991",
        )
        def hold_escrow(order_id):
            return {"status": "held", "order_id": order_id}

        res = hold_escrow("ord_123")
        self.assertEqual(res["status"], "held")

        with open(self.test_log, "r") as f:
            records = [json.loads(line) for line in f if line.strip()]

        allowed = [r for r in records if r["event"] == "ALLOWED"][-1]
        self.assertEqual(allowed["reversible_until"], "2026-12-10T00:00:00Z")
        self.assertEqual(allowed["settlement_ref"], "escrow_tx_991")

if __name__ == "__main__":
    unittest.main()
