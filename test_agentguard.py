import unittest
import os
from agentguard import AgentGuard, VerificationError

class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.test_log = "test_audit.log"
        self.guard = AgentGuard(
            max_spend=50,
            max_total_spend=100,
            max_calls_per_minute=10,
            idempotency_window=300,
            custom_blocked=["cancel_all"],
            log_file=self.test_log
        )

    def tearDown(self):
        if os.path.exists(self.test_log):
            os.remove(self.test_log)

    def test_safe_action_allowed(self):
        self.assertTrue(self.guard.check_action("send_email_1", amount=0))

    def test_duplicate_action_blocked(self):
        self.assertTrue(self.guard.check_action("charge_card_user_123", amount=20))
        # Exact retry within idempotency_window should be blocked
        self.assertFalse(self.guard.check_action("charge_card_user_123", amount=20))

    def test_overspend_blocked(self):
        self.assertFalse(self.guard.check_action("buy_servers", amount=60))

    def test_cumulative_session_spend_blocked(self):
        self.assertTrue(self.guard.check_action("api_call_1", amount=40))
        self.assertTrue(self.guard.check_action("api_call_2", amount=40))
        self.assertFalse(self.guard.check_action("api_call_3", amount=40))

    def test_cost_reconciliation(self):
        self.assertTrue(self.guard.check_action("variable_api", amount=30))
        self.guard.record_actual_cost("variable_api", estimated_cost=30, actual_cost=12.50)
        self.assertAlmostEqual(self.guard.total_spent, 12.50)

    def test_dangerous_word_blocked(self):
        self.assertFalse(self.guard.check_action("delete_database", amount=0))

    def test_custom_blocked_word(self):
        self.assertFalse(self.guard.check_action("cancel_all_subscriptions", amount=0))

    def test_infinite_loop_blocked(self):
        for i in range(10):
            self.assertTrue(self.guard.check_action(f"ping_api_{i}", amount=1))
        self.assertFalse(self.guard.check_action("ping_api_11", amount=1))

    def test_verify_after_act_failure(self):
        @self.guard.protect(cost=10, verify_fn=lambda res: res.get("status") == "confirmed")
        def flaky_order_tool():
            return {"status": "timed_out"}

        with self.assertRaises(VerificationError):
            flaky_order_tool()

    def test_openai_tool_call_guard(self):
        safe_call = {"function": {"name": "search_docs", "arguments": '{"query": "pricing"}'}}
        risky_call = {"function": {"name": "delete_database", "arguments": '{"table": "users"}'}}
        cost_map = {"search_docs": 1}

        self.assertTrue(self.guard.guard_openai_tool_call(safe_call, cost_map))
        self.assertFalse(self.guard.guard_openai_tool_call(risky_call, cost_map))

if __name__ == "__main__":
    unittest.main()
