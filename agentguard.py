import datetime
import json
import time
import urllib.request
from functools import wraps

class AgentGuard:
    def __init__(
        self,
        max_spend=50,
        max_total_spend=500,
        max_calls_per_minute=30,
        custom_blocked=None,
        log_file="agent_audit.log",
        webhook_url=None
    ):
        self.max_spend = max_spend
        self.max_total_spend = max_total_spend
        self.total_spent = 0.0
        self.max_calls_per_minute = max_calls_per_minute
        self.log_file = log_file
        self.webhook_url = webhook_url
        self.call_timestamps = []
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
                headers={"Content-Type": "application/json", "User-Agent": "AgentGuard/0.6"}
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            print(f"⚠️ Alert failed to send: {e}")

    def _log(self, status, action_name, amount, reason):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{timestamp}] {status} | Action: {action_name} | Cost: ${amount} | SessionTotal: ${self.total_spent} | {reason}\n"
        with open(self.log_file, "a") as f:
            f.write(entry)
        if status == "BLOCKED":
            self._send_alert(
                f"🚨 **AgentGuard Blocked Action!**\n"
                f"• **Action:** `{action_name}` (${amount})\n"
                f"• **Session Spend:** ${self.total_spent}/${self.max_total_spend}\n"
                f"• **Reason:** {reason}"
            )

    def reset_session_spend(self):
        """Reset cumulative session spend counter."""
        self.total_spent = 0.0

    def check_action(self, action_name, amount=0):
        # Rule 1: Stop infinite loops / rate-limit spikes
        now = time.time()
        self.call_timestamps = [t for t in self.call_timestamps if now - t < 60]
        if len(self.call_timestamps) >= self.max_calls_per_minute:
            reason = f"Rate limit exceeded ({self.max_calls_per_minute} calls/min) - possible infinite loop"
            self._log("BLOCKED", action_name, amount, reason)
            print(f"🛑 BLOCKED! {reason}")
            return False
        self.call_timestamps.append(now)

        # Rule 2: Stop dangerous keywords
        for word in self.blocked_words:
            if word in action_name.lower():
                reason = f"Blocked dangerous keyword '{word}'"
                self._log("BLOCKED", action_name, amount, reason)
                print(f"🛑 BLOCKED! {reason}")
                return False

        # Rule 3: Stop single-action overspending
        if amount > self.max_spend:
            reason = f"Cost ${amount} exceeds single-action ${self.max_spend} limit"
            self._log("BLOCKED", action_name, amount, reason)
            print(f"🛑 BLOCKED! {reason}")
            return False

        # Rule 4: Stop cumulative session budget overrun
        if (self.total_spent + amount) > self.max_total_spend:
            reason = f"Total spend ${self.total_spent + amount} exceeds session cap of ${self.max_total_spend}"
            self._log("BLOCKED", action_name, amount, reason)
            print(f"🛑 BLOCKED! {reason}")
            return False

        self.total_spent += amount
        self._log("ALLOWED", action_name, amount, "Passed all safety checks")
        print(f"✅ ALLOWED! '{action_name}' is safe (Session total: ${self.total_spent}).")
        return True

    def protect(self, cost=0):
        """One-line decorator to protect any Python or LangChain tool function."""
        def decorator(func):
            @wraps(func)
            def wrapper(*args, **kwargs):
                action_name = f"{func.__name__}({args}, {kwargs})"
                if not self.check_action(action_name, amount=cost):
                    raise PermissionError(f"AgentGuard blocked execution of {func.__name__}")
                return func(*args, **kwargs)
            return wrapper
        return decorator

    def guard_openai_tool_call(self, tool_call, cost_map=None):
        """Validate an OpenAI tool_call object (or dict) before executing it."""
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
