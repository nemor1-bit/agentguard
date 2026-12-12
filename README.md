# 🛡️ AgentGuard
![Tests](https://github.com/nemor1-bit/agentguard/actions/workflows/tests.yml/badge.svg)
[![PyPI version](https://img.shields.io/pypi/v/agentguard-seatbelt.svg)](pypi.org/project/agentguard-seatbelt/)


**The zero-dependency runtime seatbelt, loop killer, and human-approval gate for AI Agents.**

https://nemor1-bit.github.io/agentguard/

AgentGuard protects production AI agents from the quiet failures that dollar caps alone miss—stopping consecutive tool loops, duplicate retries on timeouts, unverified side effects, and unapproved irreversible actions.

### 📦 Installation
```bash
pip install agentguard-seatbelt


```

### ⚡ Quickstart (`v1.1.1`)

```python
from agentguard import AgentGuard

guard = AgentGuard(
    max_spend=50,                       # Max \$50 per action
    max_total_spend=500,                # Max \$500 across the session
    max_consecutive_repeats=4,          # Kill stuck loops repeating the same tool
    idempotency_window=300,             # Block duplicate retries within 5 minutes
    require_approval_for=["send_email", "charge_card"],
    approval_callback=lambda action, cost: input(f"Approve {action}? (y/n): ") == "y",
    webhook_url="https://slack.com"
)

# Protect any tool with human approval + verify-after-act
@guard.protect(
    cost_fn=lambda user_id, amount: amount,
    verify_fn=lambda result, user_id, amount: result.get("paid") is True
)
def charge_card(user_id, amount):
    return {"paid": True, "tx_id": "tx_991"}

charge_card("usr_42", 25)  # Pauses for human approval -> executes -> verifies effect
charge_card("usr_42", 25)  # 🛑 Blocked automatically (duplicate action within 300s)
```
### What's New in `v1.1.1`

- **Two-Phase Timeout Audit Lifecycle (`ATTEMPT_STARTED` -> `EXECUTION_TIMEOUT`):** Wrapped tools log `ATTEMPT_STARTED` with their `idempotency_key` before dispatch and `EXECUTION_TIMEOUT` on `TimeoutError`, distinguishing ambiguous upstream timeouts from confirmed executions.
- **Opt-In Crash-Recovery Spend Hydration (`persist_state=True`):** Replays `agent_audit.log` on startup to restore `total_spent` and the active 60-second dollar velocity window across process restarts.
- **Additive Dispute & Escrow Hooks (`reversible_until`, `settlement_ref`):** Stamp optional delayed-settlement metadata directly onto `schema_version: "1.0"` JSONL audit records without breaking downstream parsers.

```python
from agentguard import AgentGuard

guard = AgentGuard(
    max_spend=50.0,
    max_total_spend=200.0,
    max_spend_per_minute=60.0,
    persist_state=True,  # Reconstructs spend & 60s velocity window from JSONL log on restart
)

@guard.protect(
    cost=15.0,
    reversible_until="2026-12-10T00:00:00Z",
    settlement_ref="escrow_tx_991",
)
def settle_payment(invoice_id: str):
    return {"paid": invoice_id}
```

### ✨ Core Production Checks
* **Aggregate Dollar-Velocity Caps (`max_spend_per_minute`):** Stops rapid spend bleed (e.g., ten $2 calls in 60 seconds) even when every single action is under `max_spend`.
* **Strict Tool Allowlisting (`allowed_tools`):** Eliminates keyword whack-a-mole by blocking any tool not explicitly allowlisted.
* **Dry-Run / Shadow Preview Mode (`dry_run=True`):** Simulates full agent workflows through every policy check and outputs a projected spend receipt (`get_dry_run_summary()`) before committing real side effects.

* **Consecutive Tool-Loop Detection (`max_consecutive_repeats`):** Halts runs when an agent calls the same tool repeatedly—even if arguments change slightly or calls are spaced out.

* **Human-in-the-Loop Approval Gate (`require_approval_for`):** Pauses execution on irreversible actions (`send`, `pay`, `delete`) until a human approves via callback or webhook.
* **Duplicate-Action Prevention (Idempotency):** Automatically hashes `(action, args, kwargs)` to block double-charges and duplicate emails after API timeouts.
* **Verify-After-Act (`verify_fn`):** Runs a lightweight post-execution check to catch silent failures when an agent reports success without the real-world effect occurring.
* **Two-Phase Variable Cost Accounting:** Supports dynamic pre-flight `cost_fn` estimation plus `record_actual_cost()` post-call reconciliation.
* **OpenAI Tool Validation & Alerts:** Native `guard_openai_tool_call()`, keyword kill-switches, timestamped audit logs, and Slack/Discord alerts.
### 🏢 Free Design Partner Rollout & Enterprise Cloud

- **Early Adopters (3 Spots Left):** Running OpenAI, LangChain, or MCP agents in production? Book a **free 45-minute guardrail review & custom wrapper PR** (tailored `cost_fn`, `persist_state`, `verify_fn`, and Slack/PagerDuty alerts) in exchange for honest feedback and a quote. [Claim a free setup spot](https://nemor1-bit.github.io/agentguard/) or email `Tippertrucksolutions@hotmail.com`.
- **Enterprise Cloud (Coming Soon):** Need distributed Redis idempotency, SOC2/HIPAA tamper-evident audit logs, global kill-switches, and RBAC for multi-agent fleets? [Join the Enterprise Waitlist](https://nemor1-bit.github.io/agentguard/).
