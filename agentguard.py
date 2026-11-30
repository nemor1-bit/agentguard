import datetime
import hashlib
import json
import time
import urllib.request
from functools import wraps

class VerificationError(Exception):
    """Raised when an action executes but fails post-action effect verification."""
    pass

class ApprovalDeniedError(PermissionError):
    """Raised when a human reviewer denies or times out on an irreversible action."""
    pass

class AgentGuard:
    def __init__(
        self,
        max_spend=50,
        max_total_spend=500,
        max_calls_per_minute=30,
        max_consecutive_repeats=4,
        idempotency_window=300,
        custom_blocked=None,
        require_approval_for=None,
        approval_callback=None,
        log_file="agent_audit.log",
        webhook_url=None
    ):
        self.max_spend = max_spend
        self.max_total_spend = max_total_spend
        self.total_spent = 0.0
        self.max_calls_per_minute = max_calls_per_minute
        self.max_consecutive_repeats = max_consecutive_repeats
        self.idempotency_window = idempotency_window
        self.log_file = log_file
        self.webhook_url = webhook_url
        self.approval_callback = approval_callback
        self.require_approval_for = require_approval_for or []
        self.call_timestamps = []
        self.recent_tool_names = []
        self.seen_idempotency_keys = {}
        self.blocked_words = ["delete_database", "drop_table", "transfer_all_money", "rm -rf"]
        if custom_blocked:
            self.blocked_words.extend(custom_blocked)

    def _send_alert(self, message):
        if not self.webhook_url:
            return
        try:
            payload = json.dumps({"text": message, "content": message}).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": "AgentGuard/0.9"}
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            print(f"⚠️ Alert failed to send: {e}")

    def _log(self, status, action_name, amount, reason):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{timestamp}] {status} | Action: {action_name} | Cost: ${amount:.4f} | SessionTotal: ${self.total_spent:.4f} | {reason}\n"
        with open(self.log_file, "a") as f:
            f.write(entry)
        if status in ("BLOCKED", "VERIFY_FAILED", "APPROVAL_DENIED"):
            self._send_alert(
                f"🚨 **AgentGuard {status}!**\n"
                f"• **Action:** `{action_name}` (${amount:.2f})\n"
                f"• **Session Spend:** ${self.total_spent:.2f}/${self.max_total_spend:.2f}\n"
                f"• **Reason:** {reason}"
            )

    def _derive_idempotency_key(self, action_name):
        return hashlib.sha256(action_name.encode("utf-8")).hexdigest()[:16]

    def _extract_tool_name(self, action_name):
        return action_name.split("(", 1)[0].strip()

    def reset_session_spend(self):
        self.total_spent = 0.0

    def record_actual_cost(self, action_name, estimated_cost, actual_cost):
        diff = actual_cost - estimated_cost
        self.total_spent = max(0.0, self.total_spent + diff)
        self._log("RECONCILED", action_name, actual_cost, f"Adjusted from est ${estimated_cost:.4f} to actual ${actual_cost:.4f}")

    def check_action(self, action_name, amount=0, idempotency_key=None):
        now = time.time()
        tool_name = self._extract_tool_name(action_name)

        # Rule 1: Duplicate-action prevention (Idempotency)
        if self.idempotency_window > 0:
            self.seen_idempotency_keys = {
                k: ts for k, ts in self.seen_idempotency_keys.items()
                if now - ts < self.idempotency_window
            }
            key = idempotency_key or self._derive_idempotency_key(action_name)
            if key in self.seen_idempotency_keys:
                reason = f"Duplicate action blocked (idempotency key '{key}' already executed within {self.idempotency_window}s)"
                self._log("BLOCKED", action_name, amount, reason)
                print(f"🛑 BLOCKED! {reason}")
                return False

        # Rule 2: Consecutive tool-loop detection (even with varying arguments)
        if self.max_consecutive_repeats > 0:
            trailing_repeats = 0
            for prev_tool in reversed(self.recent_tool_names):
                if prev_tool == tool_name:
                    trailing_repeats += 1
                else:
                    break
            if trailing_repeats >= self.max_consecutive_repeats:
                reason = f"Consecutive loop detected ('{tool_name}' called {trailing_repeats + 1} times in a row)"
                self._log("BLOCKED", action_name, amount, reason)
                print(f"🛑 BLOCKED! {reason}")
                return False

        # Rule 3: Rate-limit spike protection
        self.call_timestamps = [t for t in self.call_timestamps if now - t < 60]
        if len(self.call_timestamps) >= self.max_calls_per_minute:
            reason = f"Rate limit exceeded ({self.max_calls_per_minute} calls/min)"
            self._log("BLOCKED", action_name, amount, reason)
            print(f"🛑 BLOCKED! {reason}")
            return False

        # Rule 4: Stop dangerous keywords
        for word in self.blocked_words:
            if word in action_name.lower():
                reason = f"Blocked dangerous keyword '{word}'"
                self._log("BLOCKED", action_name, amount, reason)
                print(f"🛑 BLOCKED! {reason}")
                return False

        # Rule 5: Stop single-action overspending
        if amount > self.max_spend:
            reason = f"Cost ${amount} exceeds single-action ${self.max_spend} limit"
            self._log("BLOCKED", action_name, amount, reason)
            print(f"🛑 BLOCKED! {reason}")
            return False

        # Rule 6: Stop cumulative session budget overrun
        if (self.total_spent + amount) > self.max_total_spend:
            reason = f"Total spend ${self.total_spent + amount} exceeds session cap of ${self.max_total_spend}"
            self._log("BLOCKED", action_name, amount, reason)
            print(f"🛑 BLOCKED! {reason}")
            return False

        # Rule 7: Human-in-the-Loop Approval Gate for irreversible actions
        needs_approval = any(keyword.lower() in action_name.lower() for keyword in self.require_approval_for)
        if needs_approval:
            self._send_alert(f"⏸️ **Approval Required:** `{action_name}` (${amount:.2f}) is awaiting human confirmation.")
            approved = False
            if self.approval_callback:
                approved = bool(self.approval_callback(action_name, amount))
            if not approved:
                reason = f"Human approval denied or missing for irreversible action '{action_name}'"
                self._log("APPROVAL_DENIED", action_name, amount, reason)
                print(f"🛑 APPROVAL DENIED! {reason}")
                return False
            self._log("APPROVED", action_name, amount, "Human reviewer approved irreversible action")

        # Passed all checks: record state and spend
        self.call_timestamps.append(now)
        self.recent_tool_names.append(tool_name)
        if self.idempotency_window > 0:
            key = idempotency_key or self._derive_idempotency_key(action_name)
            self.seen_idempotency_keys[key] = now
        self.total_spent += amount
        self._log("ALLOWED", action_name, amount, "Passed all safety checks")
        print(f"✅ ALLOWED! '{action_name}' is safe (Session total: ${self.total_spent:.2f}).")
        return True

    def protect(self, cost=0, cost_fn=None, verify_fn=None, require_approval=False):
        """Decorator with loop detection, idempotency, human approval gate, and post-action verification."""
        def decorator(func):
            @wraps(func)
            def wrapper(*args, **kwargs):
                estimated_cost = cost_fn(*args, **kwargs) if cost_fn else cost
                action_name = f"{func.__name__}({args}, {kwargs})"

                if require_approval and func.__name__ not in self.require_approval_for:
                    self.require_approval_for.append(func.__name__)

                if not self.check_action(action_name, amount=estimated_cost):
                    raise PermissionError(f"AgentGuard blocked execution of {func.__name__}")

                result = func(*args, **kwargs)

                if verify_fn and not verify_fn(result, *args, **kwargs):
                    reason = f"Post-action verification failed for {func.__name__}"
                    self._log("VERIFY_FAILED", action_name, estimated_cost, reason)
                    raise VerificationError(reason)

                return result
            return wrapper
        return decorator

    def guard_openai_tool_call(self, tool_call, cost_map=None):
        cost_map = cost_map or {}
        if isinstance(tool_call, dict):
            fn_name = tool_call.get("function", {}).get("name", "unknown_tool")
            fn_args = tool_call.get("function", {}).get("arguments", "")
        else:
            fn_name = getattr(tool_call.function, "name", "unknown_tool")
            fn_args = getattr(tool_call.function, "arguments", "")

        cost = cost_map.get(fn_name, 0)
        action_signature = f"{fn_name}({fn_args})"
        return self.check_action(action_signature, amount=cost)
