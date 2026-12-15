# 🛡️ AgentGuard (`agentguard-seatbelt`)

[![PyPI version](https://img.shields.io/pypi/v/agentguard-seatbelt.svg)](https://pypi.org/project/agentguard-seatbelt/)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-green.svg)](https://opensource.org/licenses/Apache-2.0)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)]()

**Zero-dependency runtime guardrails for tool-calling AI agents in Python.**  
Stop runaway API spend, consecutive tool loops, duplicate side effects after upstream timeouts, and unauthorized mutations at the tool boundary — without standing up Redis or a heavy gateway proxy.

---

## 📦 Installation

```bash
pip install agentguard-seatbelt
```

---

## ⚡ Quickstart

```python
from agentguard import AgentGuard

def reconcile_charge(key, record):
    # Query your payment provider on startup for unresolved ATTEMPT_STARTED keys.
    # Return False if it never landed (refunds budget & releases key),
    # True (or (True, "stripe_ch_123")) if settled, or a float for partial settlement.
    return (True, "stripe_ch_991")

guard = AgentGuard(
    max_spend=50.0,
    max_total_spend=200.0,
    max_spend_per_minute=60.0,
    tool_limits={"charge_card": 100.0},
    idempotency_window=300,
    persist_state=True,
    reconcile_fn=reconcile_charge,
    delegated_by="user:alice@acme.io",
    authorized_scope="billing:refunds<=50",
    agent_id="support-bot-02",
)

@guard.protect(
    cost_fn=lambda order_id, amount: amount,
    idempotency_key_fn=lambda order_id, amount: f"charge:{order_id}",
    verify_fn=lambda res, order_id, amount: res.get("paid") is True,
)
def charge_card(order_id: str, amount: float, idempotency_key: str = ""):
    # AgentGuard automatically injects `idempotency_key` if the tool accepts it
    return {"paid": True, "tx_id": "tx_991"}
```

---

### 🆕 What's New in v1.1.10

- **SOC & SIEM Audit Schema (`schema_version: 1.1`):** Every JSONL log line includes `session_id`, `trace_id`, explicit `outcome`, and `severity` fields so Splunk and Wazuh decoders can correlate and alert on events without inferring state from event names.
- **Per-Attempt Tracking (`attempt_id`):** Separates individual execution attempts (`att_...`) from the logical `idempotency_key` across retries and reconciliation events.
- **Delegation & Principal Metadata (`delegated_by`, `authorized_scope`, `agent_id`):** Preserves which human or service authorized the agent and under what scope on every audit line.
- **Emergency Kill Switch (`guard.kill()` / `guard.resume()`):** Immediately halts new tool dispatches (`KILLED` / `BLOCKED`) while pinning active in-flight keys for reconciliation.
- **Per-Tool Spend Caps (`tool_limits`):** Enforces cumulative budget caps per individual tool (`tool_limits={"charge_card": 100.0}`) alongside global session and velocity limits.
- **Startup Crash Reconciliation & Settlement References (`reconcile_fn` / `reconcile_attempt()`):** Unresolved `ATTEMPT_STARTED` keys stay **fail-closed** across restarts and reconcile against upstream providers with `settlement_ref` linking.
- **Dry-Run / Shadow Preview Mode (`dry_run=True`):** Simulates execution plans (`get_dry_run_summary()`) without triggering side effects.

---

### 🔒 Core Production Checks

- **Single-Action, Session, Per-Tool & Velocity Spend Caps:** Enforces `max_spend`, `max_total_spend`, `tool_limits`, and a rolling 60-second `max_spend_per_minute` window.
- **Duplicate-Action Idempotency & Timeout Lifecycle:** Tracks `ALLOWED`, `ATTEMPT_STARTED`, `EXECUTION_TIMEOUT`, `EXECUTION_ERROR`, `VERIFY_FAILED`, `ATTEMPT_COMPLETED`, and `RECONCILED` in structured JSONL logs.
- **Consecutive Tool-Loop Killer & Rate Limiter:** Stops agents stuck repeating the same tool (`max_consecutive_repeats`) or exceeding `max_calls_per_minute`.
- **Allowlists, Keyword Blocks & Human-in-the-Loop Approvals:** Enforces `allowed_tools`, `custom_blocked` patterns, emergency `kill()` switches, and `require_approval_for` callbacks (`ApprovalDeniedError`).
- **OpenAI Tool-Call Wrapper:** Guard raw tool-call payloads directly via `guard.guard_openai_tool_call(tool_call, cost_map={...})`.

---

## 📄 License

Apache License 2.0 — see [LICENSE](LICENSE) for details.
