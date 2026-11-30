# 🛡️ AgentGuard
**The open-source seatbelt, alert system, and audit log for AI Agents.**

🌐 **Website & Enterprise Waitlist:** https://nemor1-bit.github.io/agentguard/


AgentGuard is a lightweight safety layer that stops your AI agents from making expensive or destructive mistakes in production—sending instant alerts and keeping a timestamped audit log of every decision.

### ✨ Features (v0.3)
* **Spending Limits:** Automatically block AI actions that exceed your dollar budget.
* **Keyword Kill-Switch:** Stop dangerous commands (`delete_database`, `rm -rf`, etc.) plus your own custom blocked words.
* **Real-Time Alerts:** Instant Slack & Discord webhook notifications whenever an agent attempts a blocked action.
* **Audit Logging:** Automatically saves every allowed and blocked action with timestamps to `agent_audit.log`.

### ⚡ Quickstart
```python
from agentguard import AgentGuard

# Set a \$50 spend limit, custom blocked words, and Slack/Discord alerts
guard = AgentGuard(
    max_spend=50,
    custom_blocked=["cancel_subscription"],
    webhook_url="https://slack.com"
)

# Check an action before your AI runs it
if guard.check_action("buy_cloud_servers", amount=500):
    run_agent_tool()
```

### 🏢 Enterprise Cloud (Coming Soon)
Need team permissions (RBAC), SOC2 compliance logs, and 24/7 monitoring for 10,000+ agents? [Join the Enterprise Waitlist](https://github.io).
