import unittest
import os
from agentguard import AgentGuard

class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.test_log = "test_audit.log"
        self.guard = AgentGuard(
            max_spend=50,
            max_calls_per_minute=3,
            custom_blocked=["cancel_all"],
            log_file=self.test_log
        )

    def tearDown(self):
        if os.path.exists(self.test_log):
            os.remove(self.test_log)

    def test_safe_action_allowed(self):
        self.assertTrue(self.guard.check_action("send_email", amount=0))

    def test_overspend_blocked(self):
        self.assertFalse(self.guard.check_action("buy_servers", amount=100))

    def test_dangerous_word_blocked(self):
        self.assertFalse(self.guard.check_action("delete_database", amount=0))

    def test_custom_blocked_word(self):
        self.assertFalse(self.guard.check_action("cancel_all_subscriptions", amount=0))

    def test_infinite_loop_blocked(self):
        self.assertTrue(self.guard.check_action("ping_api", amount=1))
        self.assertTrue(self.guard.check_action("ping_api", amount=1))
        self.assertTrue(self.guard.check_action("ping_api", amount=1))
        # 4th call within 60 seconds should be blocked automatically
        self.assertFalse(self.guard.check_action("ping_api", amount=1))

    def test_protect_decorator(self):
        @self.guard.protect(cost=200)
        def expensive_tool():
            return "Done"

        with self.assertRaises(PermissionError):
            expensive_tool()

if __name__ == "__main__":
    unittest.main()

