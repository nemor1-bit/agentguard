# 🛡️ AgentGuard
![Tests](https://github.com/nemor1-bit/agentguard/actions/workflows/tests.yml/badge.svg)


**The open-source seatbelt, budget cap, and audit log for AI Agents.**

🌐 **Website & Enterprise Waitlist:** https://nemor1-bit.github.io/agentguard/


AgentGuard is a zero-dependency safety layer that stops your AI agents from overspending, looping infinitely, or running destructive commands in production—sending instant Slack/Discord alerts and keeping a timestamped audit log of every decision.

### 📦 Installation
```bash
pip install git+https://github.com/nemor1-bit/agentguard.git

```

### ⚡ One-Line Quickstart (`v0.6`)
Wrap any Python or LangChain tool function with `@guard.protect()` to enforce per-action spending limits, cumulative session budgets, and loop protection:

```python
from agentguard import AgentGuard

guard = AgentGuard(
    max_spend=50,               # Max $50 per single action
    max_total_spend=500,        # Max $500 across the entire session
    max_calls_per_minute=30,    # Stop runaway infinite loops
    custom_blocked=["cancel_subscription"],
    webhook_url="https://slack.com"
)

@guard.protect(cost=500)
def buy_cloud_servers(server_type):
    return f"Purchased {server_type}"

# Automatically blocked because \$500 > \$50 max_spend!
buy_cloud_servers("GPU-Cluster")
```

### 🤖 Native OpenAI Tool-Call Protection
Validate OpenAI `tool_calls` before executing them in your agent loop:

```python
cost_map = {"search_docs": 1, "provision_gpu": 80}

if guard.guard_openai_tool_call(tool_call, cost_map=cost_map):
    execute_tool(tool_call)
```

### ✨ Features
* **One-Line Decorator (`@guard.protect`):** Drop straight onto Python, LangChain, or CrewAI tool functions.
* **OpenAI Tool Validation (`guard_openai_tool_call`):** Inspect OpenAI function calls and costs before execution.
* **Cumulative Session Budgets:** Enforce hard `max_total_spend` caps across multi-step agent runs.
* **Infinite-Loop Protection:** Automatically halts runaway agents exceeding `max_calls_per_minute`.
* **Keyword Kill-Switch:** Block dangerous commands (`delete_database`, `rm -rf`, etc.) plus custom blocked words.
* **Real-Time Alerts:** Instant Slack & Discord webhook notifications whenever an action is blocked.
* **Audit Logging:** Timestamped log of every action and cumulative spend in `agent_audit.log`.

### 🏢 Enterprise Cloud (Coming Soon)
Need team permissions (RBAC), SOC2 compliance logs, and 24/7 monitoring for 10,000+ agents? [Join the Enterprise Waitlist]https://nemor1-bit.github.io/agentguard/

