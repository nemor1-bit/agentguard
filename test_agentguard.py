import unittest
import os
from agentguard import AgentGuard

class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.test_log = "test_audit.log"
        self.guard = AgentGuard(
            max_spend=50,
            max_total_spend=100,
            max_calls_per_minute=5,
            custom_blocked=["cancel_all"],
            log_file=self.test_log
        )

    def tearDown(self):
        if os.path.exists(self.test_log):
            os.remove(self.test_log)

    def test_safe_action_allowed(self):
        self.assertTrue(self.guard.check_action("send_email", amount=0))

    def test_overspend_blocked(self):
        self.assertFalse(self.guard.check_action("buy_servers", amount=60))

    def test_cumulative_session_spend_blocked(self):
        self.assertTrue(self.guard.check_action("api_call_1", amount=40))
        self.assertTrue(self.guard.check_action("api_call_2", amount=40))
        # 3rd call pushes total to $120 > $100 max_total_spend
        self.assertFalse(self.guard.check_action("api_call_3", amount=40))

    def test_dangerous_word_blocked(self):
        self.assertFalse(self.guard.check_action("delete_database", amount=0))

    def test_custom_blocked_word(self):
        self.assertFalse(self.guard.check_action("cancel_all_subscriptions", amount=0))

    def test_infinite_loop_blocked(self):
        for _ in range(5):
            self.assertTrue(self.guard.check_action("ping_api", amount=1))
        self.assertFalse(self.guard.check_action("ping_api", amount=1))

    def test_protect_decorator(self):
        @self.guard.protect(cost=200)
        def expensive_tool():
            return "Done"

        with self.assertRaises(PermissionError):
            expensive_tool()

    def test_openai_tool_call_guard(self):
        safe_call = {"function": {"name": "search_docs", "arguments": '{"query": "pricing"}'}}
        risky_call = {"function": {"name": "delete_database", "arguments": '{"table": "users"}'}}
        expensive_call = {"function": {"name": "provision_gpu", "arguments": '{"count": 4}'}}

        cost_map = {"search_docs": 1, "provision_gpu": 80}

        self.assertTrue(self.guard.guard_openai_tool_call(safe_call, cost_map))
        self.assertFalse(self.guard.guard_openai_tool_call(risky_call, cost_map))
        self.assertFalse(self.guard.guard_openai_tool_call(expensive_call, cost_map))

if __name__ == "__main__":
    unittest.main()
