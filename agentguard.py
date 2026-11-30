import datetime

class AgentGuard:
    def __init__(self, max_spend=50, custom_blocked=None, log_file="agent_audit.log"):
        self.max_spend = max_spend
        self.log_file = log_file
        self.blocked_words = ["delete_database", "drop_table", "transfer_all_money", "rm -rf"]
        if custom_blocked:
            self.blocked_words.extend(custom_blocked)

    def _log(self, status, action_name, amount, reason):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{timestamp}] {status} | Action: {action_name} | Cost: ${amount} | {reason}\n"
        with open(self.log_file, "a") as f:
            f.write(entry)

    def check_action(self, action_name, amount=0):
        # Rule 1: Stop dangerous commands
        for word in self.blocked_words:
            if word in action_name.lower():
                reason = f"Blocked dangerous keyword '{word}'"
                self._log("BLOCKED", action_name, amount, reason)
                print(f"🛑 BLOCKED! {reason}")
                return False

        # Rule 2: Stop overspending
        if amount > self.max_spend:
            reason = f"Cost ${amount} exceeds ${self.max_spend} limit"
            self._log("BLOCKED", action_name, amount, reason)
            print(f"🛑 BLOCKED! {reason}")
            return False

        # Safe to run
        self._log("ALLOWED", action_name, amount, "Passed all safety checks")
        print(f"✅ ALLOWED! '{action_name}' is safe.")
        return True

