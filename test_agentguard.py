import os
import tempfile
import unittest
from agentguard import AgentGuard, ApprovalDeniedError, VerificationError


class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self.tmp_dir.name, "test_audit.log")

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_spend_caps_and_velocity(self):
        guard = AgentGuard(
            max_spend=50,
            max_total_spend=100,
            max_spend_per_minute=70,
            log_file=self.log_path,
        )
        self.assertTrue(guard.check_action("search_web()", amount=40.0))
        self.assertFalse(guard.check_action("search_web()", amount=60.0))
        self.assertFalse(guard.check_action("search_web()", amount=40.0))

    def test_per_tool_limits(self):
        guard = AgentGuard(
            max_spend=100,
            max_total_spend=500,
            tool_limits={"sms_send": 10.0},
            log_file=self.log_path,
        )
        self.assertTrue(guard.check_action("sms_send()", amount=6.0))
        self.assertFalse(guard.check_action("sms_send()", amount=5.0))
        self.assertTrue(guard.check_action("search_web()", amount=50.0))

    def test_kill_switch_and_resume(self):
        guard = AgentGuard(log_file=self.log_path)
        self.assertTrue(guard.check_action("read_db()", amount=1.0))
        guard.kill("emergency halt")
        self.assertFalse(guard.check_action("read_db()", amount=1.0))
        guard.resume()
        self.assertTrue(guard.check_action("read_db()", amount=1.0))

    def test_approval_denied_raises(self):
        guard = AgentGuard(
            require_approval_for=["wire_transfer"],
            approval_callback=lambda action, amount: False,
            log_file=self.log_path,
        )
                with self.assertRaises(ApprovalDeniedError):
            guard.check_action("wire_transfer()", amount=25.0)


    def test_dry_run_summary(self):
        guard = AgentGuard(max_spend=100, dry_run=True, log_file=self.log_path)
        self.assertTrue(guard.check_action("book_flight()", amount=80.0))
        summary = guard.get_dry_run_summary()
        self.assertEqual(summary["total_planned_actions"], 1)
        self.assertAlmostEqual(summary["estimated_total_cost"], 80.0)

    def test_idempotency_key_fn_and_downstream_forwarding(self):
        seen_keys = []
        guard = AgentGuard(max_spend=100, max_total_spend=200, log_file=self.log_path)

        @guard.protect(
            cost_fn=lambda order_id, amount: amount,
            idempotency_key_fn=lambda order_id, amount: f"ord:{order_id}",
        )
        def charge(order_id, amount, idempotency_key=None):
            seen_keys.append(idempotency_key)
            return {"ok": True, "key": idempotency_key}

        res1 = charge("101", 20.0)
        self.assertEqual(res1["key"], "ord:101")
        self.assertEqual(seen_keys, ["ord:101"])

        with self.assertRaises(PermissionError):
            charge("101", 20.0)

        res2 = charge("102", 20.0)
        self.assertEqual(res2["key"], "ord:102")

    def test_corrupt_log_line_hydration_warning(self):
        guard1 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            log_file=self.log_path,
        )

        @guard1.protect(
            cost=30.0,
            idempotency_key_fn=lambda order_id: f"tx:{order_id}",
        )
        def slow_charge(order_id):
            raise TimeoutError("upstream timeout")

        with self.assertRaises(TimeoutError):
            slow_charge("ord_999")

        with open(self.log_path, "a") as f:
            f.write('{"event": "RECONCILED", "broken truncated json\n')

        guard2 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            log_file=self.log_path,
        )
        self.assertIn("tx:ord_999", guard2.seen_idempotency_keys)
        self.assertAlmostEqual(guard2.total_spent, 30.0)

    def test_swallowed_response_and_status_timeout_chaos(self):
        provider_charges = []
        status_calls = [0]

        guard1 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            log_file=self.log_path,
        )

        @guard1.protect(
            cost=45.0,
            idempotency_key_fn=lambda order_id: f"chaos:{order_id}",
        )
        def flaky_payment(order_id):
            provider_charges.append(order_id)
            raise TimeoutError("swallowed response after charge")

        with self.assertRaises(TimeoutError):
            flaky_payment("ord_555")

        self.assertEqual(len(provider_charges), 1)

        def timeout_reconcile(key, rec):
            status_calls[0] += 1
            raise TimeoutError("status check timed out")

        guard2 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            log_file=self.log_path,
            reconcile_fn=timeout_reconcile,
        )
        self.assertEqual(status_calls[0], 1)
        self.assertFalse(guard2.check_action("flaky_payment()", amount=45.0, idempotency_key="chaos:ord_555"))
        self.assertAlmostEqual(guard2.total_spent, 45.0)

        guard3 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            log_file=self.log_path,
            reconcile_fn=lambda key, rec: False,
        )
        self.assertAlmostEqual(guard3.total_spent, 0.0)
        self.assertTrue(guard3.check_action("flaky_payment()", amount=45.0, idempotency_key="chaos:ord_555"))


if __name__ == "__main__":
    unittest.main()
