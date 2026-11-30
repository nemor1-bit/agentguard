import unittest
import os
from agentguard import AgentGuard, VerificationError

class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.test_log = "test_audit.log"
        self.guard = AgentGuard(
            max_spend=50,
            max_total_spend=100,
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

    def test_duplicate_action_blocked(self):
        self.assertTrue(self.guard.check_action("charge_card_user_1", amount=10))
        self.assertFalse(self.guard.check_action("charge_card_user_1", amount=10))

    def test_consecutive_loop_blocked_with_varying_args(self):
        self.assertTrue(self.guard.check_action("search_web('page 1')", amount=1))
        self.assertTrue(self.guard.check_action("search_web('page 2')", amount=1))
        self.assertTrue(self.guard.check_action("search_web('page 3')", amount=1))
        # 4th consecutive call to search_web blocked even though arguments changed
        self.assertFalse(self.guard.check_action("search_web('page 4')", amount=1))

    def test_human_approval_denied_by_default(self):
        self.assertFalse(self.guard.check_action("send_wire_transfer(500)", amount=10))

    def test_human_approval_granted_via_callback(self):
        self.guard.approval_callback = lambda action, amount: True
        self.assertTrue(self.guard.check_action("send_wire_transfer(25)", amount=25))

    def test_overspend_blocked(self):
        self.assertFalse(self.guard.check_action("buy_servers", amount=60))

    def test_cumulative_session_spend_blocked(self):
        self.assertTrue(self.guard.check_action("api_call_1", amount=40))
        self.assertTrue(self.guard.check_action("api_call_2", amount=40))
        self.assertFalse(self.guard.check_action("api_call_3", amount=40))

    def test_two_phase_cost_reconciliation(self):
        self.assertTrue(self.guard.check_action("variable_api", amount=30))
        self.guard.record_actual_cost("variable_api", estimated_cost=30, actual_cost=5)
        self.assertAlmostEqual(self.guard.total_spent, 5.0)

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

if __name__ == "__main__":
    unittest.main()
