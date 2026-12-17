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
            max_spend=50.0,
            max_total_spend=100.0,
            max_spend_per_minute=80.0,
            log_file=self.log_path,
        )
        self.assertTrue(guard.check_action("pay(1)", amount=40.0))
        self.assertFalse(guard.check_action("pay(2)", amount=60.0))
        self.assertFalse(guard.check_action("pay(3)", amount=45.0))

    def test_per_tool_limits(self):
        guard = AgentGuard(
            max_spend=100.0,
            max_total_spend=500.0,
            tool_limits={"sms_send": 10.0},
            log_file=self.log_path,
        )
        self.assertTrue(guard.check_action("sms_send(a)", amount=6.0))
        self.assertFalse(guard.check_action("sms_send(b)", amount=5.0))
        self.assertTrue(guard.check_action("email_send(c)", amount=20.0))

    def test_kill_switch_and_resume(self):
        guard = AgentGuard(log_file=self.log_path)
        self.assertTrue(guard.check_action("read_data()", amount=0.0))
        guard.kill("Emergency stop")
        self.assertFalse(guard.check_action("read_data()", amount=0.0))
        guard.resume()
        self.assertTrue(guard.check_action("read_data()", amount=0.0))

    def test_approval_denied_raises(self):
        guard = AgentGuard(
            require_approval_for=["wire_transfer"],
            approval_callback=lambda action, amt: False,
            log_file=self.log_path,
        )
        with self.assertRaises(ApprovalDeniedError):
            guard.check_action("wire_transfer(100)", amount=100.0)

    def test_dry_run_summary(self):
        guard = AgentGuard(dry_run=True, log_file=self.log_path)
        self.assertTrue(guard.check_action("book_flight()", amount=120.0))
        summary = guard.get_dry_run_summary()
        self.assertEqual(summary["total_planned_actions"], 1)
        self.assertAlmostEqual(summary["estimated_total_cost"], 120.0)
        self.assertAlmostEqual(guard.total_spent, 0.0)

    def test_idempotency_key_fn_and_downstream_forwarding(self):
        guard = AgentGuard(max_spend=100.0, max_total_spend=300.0, log_file=self.log_path)
        forwarded_keys = []

        @guard.protect(
            cost_fn=lambda order_id, amount: amount,
            idempotency_key_fn=lambda order_id, amount: f"ord:{order_id}",
        )
        def charge(order_id, amount, idempotency_key=None):
            forwarded_keys.append(idempotency_key)
            return {"status": "ok", "key": idempotency_key}

        res = charge("101", 25.0)
        self.assertEqual(res["key"], "ord:101")
        self.assertEqual(forwarded_keys, ["ord:101"])

        with self.assertRaises(PermissionError):
            charge("101", 25.0)

        res2 = charge("102", 25.0)
        self.assertEqual(res2["key"], "ord:102")

    def test_corrupt_log_line_hydration_fails_closed(self):
        guard1 = AgentGuard(
            max_spend=100.0,
            max_total_spend=200.0,
            persist_state=True,
            log_file=self.log_path,
        )

        @guard1.protect(
            cost=50.0,
            idempotency_key_fn=lambda order_id: f"tx:{order_id}",
        )
        def slow_charge(order_id):
            raise TimeoutError("upstream timeout")

        with self.assertRaises(TimeoutError):
            slow_charge("ord_999")

        with open(self.log_path, "a") as f:
            f.write('{"event": "RECONCILED", "broken truncated json\n')

        guard2 = AgentGuard(
            max_spend=100.0,
            max_total_spend=200.0,
            persist_state=True,
            log_file=self.log_path,
        )
        self.assertIn("tx:ord_999", guard2.unresolved_attempts)
        self.assertAlmostEqual(guard2.total_spent, 50.0)
        self.assertFalse(guard2.check_action("slow_charge('ord_999')", amount=50.0, idempotency_key="tx:ord_999"))

    def test_swallowed_response_and_status_timeout_chaos(self):
        """
        3-assertion chaos test:
        1. Swallowed response (TimeoutError after provider charged once) -> max 1 charge, key pinned.
        2. Status query times out on restart -> stays fail-closed (no 2nd attempt, budget still held).
        3. Clean not-found (False) from provider -> releases budget and unpins key.
        """
        provider_charges = []

        guard1 = AgentGuard(
            max_spend=100.0,
            max_total_spend=200.0,
            persist_state=True,
            log_file=self.log_path,
        )

        @guard1.protect(
            cost=40.0,
            idempotency_key_fn=lambda order_id: f"chaos:{order_id}",
        )
        def flaky_payment(order_id):
            if not provider_charges:
                provider_charges.append(order_id)
                raise TimeoutError("response swallowed after charge settled")
            provider_charges.append(order_id)
            return {"paid": True}

        # Step 1: Response swallowed -> TimeoutError raised, 1 charge recorded, retry blocked
        with self.assertRaises(TimeoutError):
            flaky_payment("ord_777")
        self.assertEqual(len(provider_charges), 1)
        with self.assertRaises(PermissionError):
            flaky_payment("ord_777")
        self.assertEqual(len(provider_charges), 1)

        # Step 2: Worker restarts, status query times out -> must stay fail-closed
        def timed_out_status_query(key, rec):
            raise TimeoutError("status endpoint timed out")

        guard2 = AgentGuard(
            max_spend=100.0,
            max_total_spend=200.0,
            persist_state=True,
            reconcile_fn=timed_out_status_query,
            log_file=self.log_path,
        )
        self.assertIn("chaos:ord_777", guard2.unresolved_attempts)
        self.assertAlmostEqual(guard2.total_spent, 40.0)
        self.assertFalse(guard2.check_action("flaky_payment('ord_777')", amount=40.0, idempotency_key="chaos:ord_777"))
        self.assertEqual(len(provider_charges), 1)

        # Step 3: Clean "not found" (False) -> releases budget and unpins key
        guard3 = AgentGuard(
            max_spend=100.0,
            max_total_spend=200.0,
            persist_state=True,
            reconcile_fn=lambda key, rec: False,
            log_file=self.log_path,
        )
        self.assertNotIn("chaos:ord_777", guard3.unresolved_attempts)
        self.assertAlmostEqual(guard3.total_spent, 0.0)
        self.assertTrue(guard3.check_action("flaky_payment('ord_777')", amount=40.0, idempotency_key="chaos:ord_777"))


if __name__ == "__main__":
    unittest.main()
