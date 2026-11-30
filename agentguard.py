import datetime
import json
import urllib.request
from functools import wraps

class AgentGuard:
    def __init__(self, max_spend=50, custom_blocked=None, log_file="agent_audit.log", webhook_url=None):
        self.max_spend = max_spend
        self.log_file = log_file
        self.webhook_url = webhook_url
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
                headers={"Content-Type": "application/json", "User-Agent": "AgentGuard/0.4"}
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            print(f"⚠️ Alert failed to send: {e}")

    def _log(self, status, action_name, amount, reason):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{timestamp}] {status} | Action: {action_name} | Cost: ${amount} | {reason}\n"
        with open(self.log_file, "a") as f:
            f.write(entry)
        if status == "BLOCKED":
            self._send_alert(f"🚨 **AgentGuard Blocked Action!**\n• **Action:** `{action_name}` (${amount})\n• **Reason:** {reason}")

    def check_action(self, action_name, amount=0):
        for word in self.blocked_words:
            if word in action_name.lower():
                reason = f"Blocked dangerous keyword '{word}'"
                self._log("BLOCKED", action_name, amount, reason)
                print(f"🛑 BLOCKED! {reason}")
                return False

        if amount > self.max_spend:
            reason = f"Cost ${amount} exceeds ${self.max_spend} limit"
            self._log("BLOCKED", action_name, amount, reason)
            print(f"🛑 BLOCKED! {reason}")
            return False

        self._log("ALLOWED", action_name, amount, "Passed all safety checks")
        print(f"✅ ALLOWED! '{action_name}' is safe.")
        return True

    def protect(self, cost=0):
        """One-line decorator to protect any AI agent tool function automatically."""
        def decorator(func):
            @wraps(func)
            def wrapper(*args, **kwargs):
                action_name = f"{func.__name__}({args}, {kwargs})"
                if not self.check_action(action_name, amount=cost):
                    raise PermissionError(f"AgentGuard blocked execution of {func.__name__}")
                return func(*args, **kwargs)
            return wrapper
        return decorator
