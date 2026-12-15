# 🛡️ AgentGuard (`agentguard-seatbelt`)

[![PyPI version](https://shields.io)](https://pypi.org)
[![Python 3.9+](https://shields.io)](https://python.org)
[![License: Apache 2.0](https://shields.io)](https://opensource.org)
[![Dependencies: Zero](https://shields.io)]()

**Zero-dependency runtime guardrails for tool-calling AI agents in Python.**  
Stop runaway API spend, consecutive tool loops, duplicate side effects after upstream timeouts, and unapproved mutations at the tool boundary—without standing up Redis or a heavy gateway proxy.

---

### 📦 Installation

~~~bash
pip install agentguard-seatbelt
~~~

---

### ⚡ Quickstart

~~~python
from agentguard import AgentGuard

def reconcile_charge(key, record):
    # Query your payment provider on startup for unresolved ATTEMPT_STARTED keys:
    # Return False if it never landed (refunds budget & releases key),
    # True if it settled, or a float for the exact settled amount.
    return True

guard = AgentGuard(
    max_spend=50.0,
    max_total_spend=200.0,
    max_spend_per_minute=60.0,
    idempotency_window=300,
    persist_state=True,
    reconcile_fn=reconcile_charge,
)

@guard.protect(
    cost_fn=lambda order_id, amount: amount,
    idempotency_key_fn=lambda order_id, amount: f"charge:{order_id}",
    verify_fn=lambda res, order_id, amount: res.get("paid") is True,
)
def charge_card(order_id: str, amount: float, idempotency_key: str = None):
    # AgentGuard automatically injects `idempotency_key` if the tool accepts it
    return {"paid": True, "tx_id": "tx_991"}
~~~

---

### 🆕 What's New in v1.1.7

- **Startup Crash Reconciliation (`reconcile_fn`):** When `persist_state=True`, unresolved `ATTEMPT_STARTED` events from a worker that crashed mid-flight stay **fail-closed** by default (reserved spend stays deducted, idempotency key stays blocked) and can automatically query your upstream provider on boot via `reconcile_fn(key, record)`.
- **Logical Idempotency Keys (`idempotency_key_fn`):** Key off `run_id + step_id` or `order_id` instead of raw argument hashes so LLM re-plans after timeouts still deduplicate cleanly.
- **Downstream Key Forwarding:** Automatically passes `idempotency_key` into wrapped tools that accept it (or with `pass_idempotency_key=True`) for provider-level deduplication.
- **Crash-Recovery Spend & Velocity Hydration (`persist_state=True`):** Replays your append-only JSONL audit log on startup to restore `total_spent`, 60-second sliding velocity windows, and active idempotency keys.
- **Dry-Run / Shadow Preview Mode (`dry_run=True`):** Evaluate agent tool plans and projected spend without executing side effects.

---

### 🔒 Core Production Checks

- **Single-Action, Session & Velocity Spend Caps:** Enforce `max_spend`, `max_total_spend`, and `max_spend_per_minute`.
- **Duplicate-Action Idempotency & Timeout Lifecycle:** Logs `ATTEMPT_STARTED`, `EXECUTION_TIMEOUT`, `EXECUTION_ERROR`, `VERIFY_FAILED`, and `ATTEMPT_COMPLETED` in structured JSONL.
- **Consecutive Tool-Loop Killer & Rate Limiter:** Blocks infinite retries (`max_consecutive_repeats`) and tool floods (`max_calls_per_minute`).
- **Allowlists, Keyword Blocks & Human-in-the-Loop Approvals:** Enforce `allowed_tools`, `custom_blocked`, and `require_approval_for` with `approval_callback`.
- **Real-Time Alerts:** Push `BLOCKED`, `VERIFY_FAILED`, `APPROVAL_DENIED`, and `EXECUTION_TIMEOUT` events to Slack or Discord via `webhook_url`.

---

### 🏢 Free Design Partner Rollout & Enterprise Cloud

- **Early Adopters (3 Spots Left):** Running OpenAI, LangChain, or MCP agents in production? Book a **free 45-minute guardrail review & custom wrapper PR** (tailored `cost_fn`, `persist_state`, `reconcile_fn`, `verify_fn`, and Slack/PagerDuty alerts) in exchange for honest feedback and a quote. [Claim a free setup spot](https://nemor1-bit.github.io/agentguard/ or email `Tippertrucksolutions@hotmail.com)`.
- **Enterprise Cloud (Coming Soon):** Need distributed Redis idempotency, SOC2/HIPAA tamper-evident audit logs, global kill-switches, and RBAC for multi-agent fleets? [Join the Enterprise Waitlist](https://nemor1-bit.github.io/agentguard/).
