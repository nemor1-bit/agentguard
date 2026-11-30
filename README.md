# 🛡️ AgentGuard
![Tests](https://github.com/nemor1-bit/agentguard/actions/workflows/tests.yml/badge.svg)


**The open-source seatbelt, alert system, and audit log for AI Agents.**

🌐 **Website & Enterprise Waitlist:** https://nemor1-bit.github.io/agentguard/


AgentGuard is a lightweight safety layer that stops your AI agents from making expensive or destructive mistakes in production—sending instant Slack/Discord alerts and keeping a timestamped audit log of every decision.

### 📦 Installation
```bash
pip install git+https://github.com/nemor1-bit/agentguard.git


```

### ⚡ One-Line Quickstart (`v0.4`)
Wrap any AI agent tool function with `@guard.protect()` to enforce spending limits, block dangerous commands, and trigger instant alerts:

```python
from agentguard import AgentGuard

guard = AgentGuard(
    max_spend=50,
    custom_blocked=["cancel_subscription"],
    webhook_url="https://slack.com"
)

# Protect any AI tool in one line
@guard.protect(cost=500)
def buy_cloud_servers(server_type):
    return f"Purchased {server_type}"

# Automatically blocked because \$500 > \$50 max_spend!
buy_cloud_servers("GPU-Cluster")
```

### ✨ Features
* **One-Line Decorator (`@guard.protect`):** Drop straight onto OpenAI, LangChain, or CrewAI tool functions.
* **Spending Limits:** Automatically block AI actions that exceed your dollar budget.
* **Keyword Kill-Switch:** Stop dangerous commands (`delete_database`, `rm -rf`, etc.) plus custom blocked words.
* **Real-Time Alerts:** Instant Slack & Discord webhook notifications whenever an action is blocked.
* **Audit Logging:** Timestamped log of every allowed and blocked action in `agent_audit.log`.

### 🏢 Enterprise Cloud (Coming Soon)
Need team permissions (RBAC), SOC2 compliance logs, and 24/7 monitoring for 10,000+ agents? [Join the Enterprise Waitlist](hthttps://nemor1-bit.github.io/agentguard/
