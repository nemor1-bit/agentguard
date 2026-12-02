import time
import json
import hashlib
import datetime
import urllib.request
import os

class AgentGuardError(Exception):
    """Raised when an AI agent violates a configured safety or budget rule."""
    pass
class VerificationError(AgentGuardError):
    """Raised when post-action verification fails."""
    pass

class AgentGuard:
    def __init__(
        self,
        max_spend=50.0,
        max_total_spend=500.0,
        max_spend_per_minute=None,
        max_calls_per_minute=10,

        max_consecutive_repeats=3,
        idempotency_window=300,
        allowed_tools=None,
        blocked_keywords=None,
        custom_blocked=None,

        require_approval_for=None,
        approval_callback=None,
        dry_run=False,
        webhook_url=None,
        log_file="agent_audit.log",
        log_format="jsonl",
        persist_state=False,
    ):
        self.max_spend = max_spend
        self.max_total_spend = max_total_spend
        self.max_spend_per_minute = max_spend_per_minute
        self.max_calls_per_minute = max_calls_per_minute


        self.max_consecutive_repeats = max_consecutive_repeats
        self.idempotency_window = idempotency_window
        self.allowed_tools = set(allowed_tools) if allowed_tools is not None else None
        self.blocked_keywords = blocked_keywords or [
            "rm -rf", "drop table", "delete from", "format c:", "shutdown"
        ]
        if custom_blocked:
         self.blocked_keywords.extend(custom_blocked)

        self.require_approval_for = set(require_approval_for or [])
        self.approval_callback = approval_callback
        self.dry_run = dry_run
        self.webhook_url = webhook_url
        self.log_file = log_file
        self.log_format = log_format
        self.persist_state = persist_state

        self.total_spent = 0.0
        self.spend_timestamps = []
        self.recent_actions = []
        self.executed_hashes = {}

        if self.persist_state:
            self._hydrate_from_log()

    def _hydrate_from_log(self):
        """Reconstruct total_spent and active 60s velocity window from JSONL audit log on startup."""
        if not self.log_file or not os.path.exists(self.log_file):
            return
        now = time.time()
        last_total = 0.0
        recent_spends = []
        try:
            with open(self.log_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if rec.get("dry_run"):
                        continue
                    if "session_total" in rec:
                        last_total = float(rec["session_total"])
                    if rec.get("event") == "ALLOWED" and float(rec.get("cost", 0.0)) > 0:
                        ts_str = rec.get("timestamp")
                        if ts_str:
                            try:
                                dt = datetime.datetime.fromisoformat(ts_str)
                                ep = dt.timestamp()
                                if now - ep <= 60.0:
                                    recent_spends.append((ep, float(rec["cost"])))
                            except Exception:
                                pass
            self.total_spent = last_total
            self.spend_timestamps = recent_spends
        except Exception:
            pass

    def _send_alert(self, message):
        if not self.webhook_url:
            return
        try:
            payload = json.dumps({"text": message, "content": message}).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": "AgentGuard/1.1"}
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            print(f"Alert failed: {e}")

    def _log(self, status, action_name, amount, reason, idempotency_key=None, reversible_until=None, settlement_ref=None):
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if self.log_format == "jsonl":
            record = {
                "schema_version": "1.0",
                "timestamp": timestamp,
                "event": status,
                "dry_run": self.dry_run,
                "tool": self._extract_tool_name(action_name),
                "action": action_name,
                "cost": round(float(amount), 6),
                "session_total": round(float(self.total_spent), 6),
                "reason": reason,
            }
            if idempotency_key is not None:
                record["idempotency_key"] = idempotency_key
            if reversible_until is not None:
                record["reversible_until"] = reversible_until
            if settlement_ref is not None:
                record["settlement_ref"] = settlement_ref
            entry = json.dumps(record) + "\n"
        else:
            mode = "DRY_RUN:" if self.dry_run else ""
            entry = f"[{timestamp}] {mode}{status} | Action: {action_name} | Cost: ${amount:.4f} | SessionTotal: ${self.total_spent:.4f} | {reason}\n"
        with open(self.log_file, "a") as f:
            f.write(entry)
        if status in ("BLOCKED", "VERIFY_FAILED", "APPROVAL_DENIED", "EXECUTION_TIMEOUT"):
            self._send_alert(
                f"AgentGuard {status} | Action: {action_name} (${amount:.2f}) | Spend: ${self.total_spent:.2f}/${self.max_total_spend:.2f} | Reason: {reason}"
            )

    def _derive_idempotency_key(self, action_name):
        return hashlib.sha256(action_name.encode()).hexdigest()[:16]

    def _extract_tool_name(self, action_name):
        return action_name.split("(", 1)[0].strip()

    def _clean_expired_state(self, now):
        self.spend_timestamps = [(t, c) for t, c in self.spend_timestamps if now - t <= 60.0]
        self.executed_hashes = {
            k: v for k, v in self.executed_hashes.items() if now - v <= self.idempotency_window
        }

    def check_action(self, action_name, estimated_cost=0.0, idempotency_key=None, reversible_until=None, settlement_ref=None):
        now = time.time()
        self._clean_expired_state(now)
        tool_name = self._extract_tool_name(action_name)

        if self.allowed_tools is not None and tool_name not in self.allowed_tools:
            reason = f"Tool '{tool_name}' is not in allowed_tools"
            self._log("BLOCKED", action_name, estimated_cost, reason, idempotency_key=idempotency_key)
            raise AgentGuardError(reason)

        lower_action = action_name.lower()
        for kw in self.blocked_keywords:
            if kw.lower() in lower_action:
                reason = f"Blocked keyword '{kw}' detected in action"
                self._log("BLOCKED", action_name, estimated_cost, reason, idempotency_key=idempotency_key)
                raise AgentGuardError(reason)

        if estimated_cost > self.max_spend:
            reason = f"Action cost ${estimated_cost:.2f} exceeds single-action limit ${self.max_spend:.2f}"
            self._log("BLOCKED", action_name, estimated_cost, reason, idempotency_key=idempotency_key)
            raise AgentGuardError(reason)

        if self.total_spent + estimated_cost > self.max_total_spend:
            reason = f"Total spend ${self.total_spent + estimated_cost:.2f} exceeds session limit ${self.max_total_spend:.2f}"
            self._log("BLOCKED", action_name, estimated_cost, reason, idempotency_key=idempotency_key)
            raise AgentGuardError(reason)
        if self.max_calls_per_minute is not None:
            recent_calls = [t for t, _ in self.recent_actions if now - t <= 60.0]
            if len(recent_calls) >= self.max_calls_per_minute:
                reason = f"Rate limit exceeded: {self.max_calls_per_minute} calls/min"
                self._log("BLOCKED", action_name, estimated_cost, reason, idempotency_key=idempotency_key)
                raise AgentGuardError(reason)

        if self.max_spend_per_minute is not None:
            window_spend = sum(c for _, c in self.spend_timestamps)
            if window_spend + estimated_cost > self.max_spend_per_minute:
                reason = f"Dollar velocity ${window_spend + estimated_cost:.2f}/min exceeds limit ${self.max_spend_per_minute:.2f}/min"
                self._log("BLOCKED", action_name, estimated_cost, reason, idempotency_key=idempotency_key)
                raise AgentGuardError(reason)

        key = idempotency_key or self._derive_idempotency_key(action_name)
        if key in self.executed_hashes:
            reason = f"Duplicate action blocked within {self.idempotency_window}s idempotency window (key={key})"
            self._log("BLOCKED", action_name, estimated_cost, reason, idempotency_key=key)
            raise AgentGuardError(reason)

        recent_tools = [t for _, t in self.recent_actions[-(self.max_consecutive_repeats - 1):]]
        if self.max_consecutive_repeats > 1 and len(recent_tools) == self.max_consecutive_repeats - 1 and all(t == tool_name for t in recent_tools):
            reason = f"Consecutive tool loop detected: '{tool_name}' called {self.max_consecutive_repeats} times in a row"
            self._log("BLOCKED", action_name, estimated_cost, reason, idempotency_key=key)
            raise AgentGuardError(reason)

        if tool_name in self.require_approval_for or action_name in self.require_approval_for:
            if not self.dry_run:
                if not self.approval_callback or not self.approval_callback(action_name, estimated_cost):
                    reason = f"Human approval denied or missing for '{action_name}'"
                    self._log("APPROVAL_DENIED", action_name, estimated_cost, reason, idempotency_key=key)
                    raise AgentGuardError(reason)

        if not self.dry_run:
            self.total_spent += estimated_cost
            self.spend_timestamps.append((now, estimated_cost))
            self.executed_hashes[key] = now

        self.recent_actions.append((now, tool_name))
        self._log(
            "ALLOWED",
            action_name,
            estimated_cost,
            "OK",
            idempotency_key=key,
            reversible_until=reversible_until,
            settlement_ref=settlement_ref,
        )
        return True

    
        
