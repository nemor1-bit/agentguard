# 🛡️ AgentGuard
![Tests](https://github.com/nemor1-bit/agentguard/actions/workflows/tests.yml/badge.svg)

**The open-source reliability & safety layer for AI Agents: idempotency, verify-after-act, spend caps, and audit logs.**

🌐 **Website & Enterprise Waitlist:** https://nemor1-bit.github.io/agentguard/

AgentGuard stops autonomous AI agents from making silent or loud production mistakes—blocking duplicate retries on timeouts, verifying that claimed actions actually succeeded, enforcing hard session budgets, and firing instant Slack/Discord alerts.

### 📦 Installation
```bash
pip install git+https://github.com/nemor1-bit/agentguard.git
```

### ⚡ Quickstart (`v0.8`)
Wrap any Python, OpenAI, or LangChain tool function with `@guard.protect()` to enforce idempotency, post-action verification, and two-phase cost tracking:

```python
from agentguard import AgentGuard

guard = AgentGuard(
    max_spend=50,               # Max \$50 per single action
    max_total_spend=500,        # Max \$500 across the entire session
    max_calls_per_minute=30,    # Stop runaway infinite loops
    idempotency_window=300,     # Block identical retries within 5 minutes
    webhook_url="https://slack.com"
)

# 1. Prevent duplicate charges & verify the side effect actually happened
@guard.protect(
    cost_fn=lambda user_id, amount: amount,
    verify_fn=lambda result, user_id, amount: result.get("paid") is True
)
def charge_customer(user_id, amount):
    return {"paid": True, "tx_id": "tx_991"}

charge_customer("usr_42", 25)   # ✅ Allowed & verified
charge_customer("usr_42", 25)   # 🛑 Blocked! Duplicate action within 300s
```

### ✨ Core Protections
* **Duplicate-Action Prevention (Idempotency):** Automatically hashes `(action, args, kwargs)` to stop agents from double-sending emails or double-charging cards after a timeout.
* **Verify-After-Act (`verify_fn`):** Runs a post-execution check to catch silent failures when an agent claims success without the real-world effect occurring.
* **Two-Phase Variable Cost Accounting:** Supports dynamic pre-flight `cost_fn` estimation plus `record_actual_cost()` post-call reconciliation.
* **Cumulative Session Budgets & Loop Caps:** Enforces `max_total_spend` and `max_calls_per_minute` across multi-step runs.
* **OpenAI Tool Validation & Alerts:** Native `guard_openai_tool_call()`, keyword kill-switches, timestamped audit logs, and Slack/Discord alerts.

### 🏢 Enterprise Cloud (Coming Soon)
Need distributed Redis idempotency across multi-node clusters, SOC2 compliance logs, and RBAC for 10,000+ agents? [Join the Enterprise Waitlist](https://nemor1-bit.github.io/agentguard/).
Need hands-on help wiring AgentGuard into your production OpenAI or LangChain agents? [Book a Priority Setup & Custom Guardrails session ($750)](https://buy.stripe.com/00wbJ2ceT7yd9hA5oh3F600).
