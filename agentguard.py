class AgentGuard:
    def __init__(self, max_spend=50):
        self.max_spend = max_spend
        self.blocked_words = ["delete_database", "drop_table", "transfer_all_money"]

    def check_action(self, action_name, amount=0):
        print(f"🤖 Robot wants to do: '{action_name}' (Cost: ${amount})")

        if action_name in self.blocked_words:
            print(f"🛑 BLOCKED! '{action_name}' is too dangerous.")
            return False

        if amount > self.max_spend:
            print(f"🛑 BLOCKED! ${amount} is over the ${self.max_spend} limit.")
            return False

        print(f"✅ ALLOWED! Action is safe.")
        return True
