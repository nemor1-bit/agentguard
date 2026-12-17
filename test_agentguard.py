import json
import os
import tempfile
import unittest
from agentguard import AgentGuard, ApprovalDeniedError, VerificationError


class TestAgentGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".jsonl")
        self.tmp.close()
        self.log_path = self.tmp.name

    def tearDown(self):
        if os.path.exists(self.log_path):
            os.remove(self.log_path)

    def test_single_and_cumulative_spend_caps(self):
        guard = AgentGuard(max_spend=50, max_total_spend=80, log_file=self.log_path)
        self.assertTrue(guard.check_action("pay_api(1)", amount=45))
        self.assertFalse(guard.check_action("pay_api(2)", amount=55))
        self.assertFalse(guard.check_action("pay_api(3)", amount=40))
        self.assertAlmostEqual(guard.total_spent, 45.0)

    def test_per_tool_limits(self):
        guard = AgentGuard(
            max_spend=100,
            max_total_spend=500,
            tool_limits={"sms_send": 15.0},
            log_file=self.log_path,
        )
        self.assertTrue(guard.check_action("sms_send(a)", amount=10.0))
        self.assertFalse(guard.check_action("sms_send(b)", amount=6.0))
        self.assertTrue(guard.check_action("email_send(c)", amount=20.0))

    def test_kill_switch_and_resume(self):
        guard = AgentGuard(log_file=self.log_path)
        guard.kill("emergency stop")
        self.assertFalse(guard.check_action("read_data()", amount=0))
        guard.resume()
        self.assertTrue(guard.check_action("read_data()", amount=0))

    def test_approval_required_raises_when_denied(self):
        guard = AgentGuard(
            require_approval_for=["transfer_funds"],
            approval_callback=lambda action, amount: False,
            log_file=self.log_path,
        )
        with self.assertRaises(ApprovalDeniedError):
            guard.check_action("transfer_funds(100)", amount=10)

    def test_idempotency_key_fn_and_downstream_forwarding(self):
        guard = AgentGuard(max_spend=100, max_total_spend=500, log_file=self.log_path)
        received_keys = []

        @guard.protect(
            cost_fn=lambda order_id, note, idempotency_key=None: 20.0,
            idempotency_key_fn=lambda order_id, note, idempotency_key=None: f"order:{order_id}",
        )
        def charge_order(order_id, note, idempotency_key=None):
            received_keys.append(idempotency_key)
            return {"ok": True, "key": idempotency_key}

        res = charge_order("ord_101", "first attempt")
        self.assertEqual(res["key"], "order:ord_101")
        self.assertEqual(received_keys, ["order:ord_101"])

        with self.assertRaises(PermissionError):
            charge_order("ord_101", "llm rephrased retry note")

        res2 = charge_order("ord_102", "legitimate second purchase")
        self.assertEqual(res2["key"], "order:ord_102")
        self.assertAlmostEqual(guard.total_spent, 40.0)

    def test_corrupt_jsonl_line_emits_loud_warning_and_stays_fail_closed(self):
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
            raise TimeoutError("upstream gateway timed out")

        with self.assertRaises(TimeoutError):
            slow_charge("ord_999")

        with open(self.log_path, "a") as f:
            f.write('{"event": "RECONCILED", "broken truncated json\\n')


        guard2 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            log_file=self.log_path,
        )
        self.assertIn("tx:ord_999", guard2.unresolved_attempts)
        self.assertAlmostEqual(guard2.total_spent, 30.0)

        with open(self.log_path, "r") as f:
            events = [json.loads(line)["event"] for line in f if line.strip().startswith("{")]
        self.assertIn("CORRUPT_LOG_LINE", events)

    def test_swallowed_timeout_and_reconcile_timeout_chaos_assertions(self):
        """
        Chaos test suggested by community review:
        1. Payment call succeeds upstream but response is swallowed (TimeoutError) -> 1 charge max.
        2. First status query (reconcile_fn) also times out -> retry remains blocked, budget stays deducted.
        3. Second status query confirms provider never received order (False) -> budget released & retry allowed.
        """
        provider_charges = []

        guard1 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            log_file=self.log_path,
        )

        @guard1.protect(
            cost=25.0,
            idempotency_key_fn=lambda order_id: f"chaos:{order_id}",
        )
        def swallowed_payment(order_id):
            provider_charges.append(order_id)
            raise TimeoutError("response swallowed after dispatch")

        # Assertion 1: Payment ran once before timeout; blind retry is blocked (1 charge total)
        with self.assertRaises(TimeoutError):
            swallowed_payment("ord_777")
        self.assertEqual(len(provider_charges), 1)
        self.assertAlmostEqual(guard1.total_spent, 25.0)

        with self.assertRaises(PermissionError):
            swallowed_payment("ord_777")
        self.assertEqual(len(provider_charges), 1)

        # Assertion 2: Worker restarts and status query (reconcile_fn) ALSO times out -> stay fail-closed
        def timed_out_status_query(key, record):
            raise TimeoutError("provider status endpoint timed out")

        guard2 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            reconcile_fn=timed_out_status_query,
            log_file=self.log_path,
        )
        self.assertAlmostEqual(guard2.total_spent, 25.0)
        self.assertIn("chaos:ord_777", guard2.unresolved_attempts)
        self.assertFalse(guard2.check_action("swallowed_payment('ord_777')", amount=25.0, idempotency_key="chaos:ord_777"))

        # Assertion 3: Subsequent status check confirms order does not exist (False) -> budget released & key unpinned
        guard3 = AgentGuard(
            max_spend=100,
            max_total_spend=200,
            persist_state=True,
            reconcile_fn=lambda key, record: False,
            log_file=self.log_path,
        )
        self.assertAlmostEqual(guard3.total_spent, 0.0)
        self.assertNotIn("chaos:ord_777", guard3.unresolved_attempts)
        self.assertTrue(guard3.check_action("swallowed_payment('ord_777')", amount=25.0, idempotency_key="chaos:ord_777"))


if __name__ == "__main__":
    unittest.main()
