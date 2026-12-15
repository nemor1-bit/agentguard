import datetime
import hashlib
import inspect
import json
import os
import sys
import time
import urllib.request
import uuid


class VerificationError(Exception):
    pass


class ApprovalDeniedError(PermissionError):
    pass


EVENT_METADATA = {
    "ALLOWED": ("success", "info"),
    "DRY_RUN_ALLOWED": ("simulated", "info"),
    "ATTEMPT_STARTED": ("pending", "info"),
    "ATTEMPT_COMPLETED": ("success", "info"),
    "COST_ADJUSTED": ("adjusted", "info"),
    "RECONCILED": ("success", "info"),
    "RESUMED": ("success", "info"),
    "BLOCKED": ("blocked", "warning"),
    "EXECUTION_TIMEOUT": ("unknown", "high"),
    "EXECUTION_ERROR": ("failure", "high"),
    "VERIFY_FAILED": ("failure", "high"),
    "APPROVAL_DENIED": ("blocked", "high"),
    "CORRUPT_LOG_LINE": ("corrupt", "high"),
    "KILLED": ("halted", "critical"),
}


class AgentGuard:
    def __init__(
        self,
        max_spend=50,
        max_total_spend=500,
        max_spend_per_minute=None,
        max_calls_per_minute=30,
        max_consecutive_repeats=4,
        idempotency_window=300,
        allowed_tools=None,
        custom_blocked=None,
        require_approval_for=None,
        approval_callback=None,
        dry_run=False,
        log_file="agent_audit.log",
        log_format="jsonl",
        webhook_url=None,
        persist_state=False,
        reconcile_fn=None,
        tool_limits=None,
        delegated_by=None,
        authorized_scope=None,
        agent_id=None,
        session_id=None,
        trace_id=None,
    ):
        self.max_spend = max_spend
        self.max_total_spend = max_total_spend
        self.max_spend_per_minute = max_spend_per_minute
        self.total_spent = 0.0
        self.max_calls_per_minute = max_calls_per_minute
        self.max_consecutive_repeats = max_consecutive_repeats
        self.idempotency_window = idempotency_window
        self.allowed_tools = set(allowed_tools) if allowed_tools else None
        self.dry_run = dry_run
        self.log_format = log_format
        self.persist_state = persist_state
        self.reconcile_fn = reconcile_fn

        self.dry_run_plan = []
        self.log_file = log_file
        self.webhook_url = webhook_url
        self.approval_callback = approval_callback
        self.require_approval_for = require_approval_for or []
        self.call_timestamps = []
        self.spend_history = []
        self.recent_tool_names = []
        self.seen_idempotency_keys = {}
        self.unresolved_attempts = {}
        self.corrupt_log_lines = []
        self.tool_limits = dict(tool_limits) if tool_limits else {}
        self.tool_spent = {}

        self.delegated_by = delegated_by
        self.authorized_scope = authorized_scope
        self.agent_id = agent_id
        self.session_id = session_id or f"sess_{uuid.uuid4().hex[:12]}"
        self.trace_id = trace_id or f"tr_{uuid.uuid4().hex[:12]}"
        self.killed = False
        self.kill_reason = None

        self.blocked_words = ["delete_database", "drop_table", "transfer_all_money", "rm -rf"]
        if custom_blocked:
            self.blocked_words.extend(custom_blocked)

        if self.persist_state:
            self._hydrate_from_log()

    def set_trace_id(self, trace_id):
        self.trace_id = trace_id

    def _new_attempt_id(self):
        return f"att_{uuid.uuid4().hex[:12]}"

    def _hydrate_from_log(self):
        if not self.log_file or not os.path.exists(self.log_file):
            return
        now = time.time()
        last_total = 0.0
        recent_spends = []
        restored_keys = {}
        in_flight = {}
        restored_tool_spent = {}
        corrupt_entries = []
        try:
            with open(self.log_file, "rb") as f:
                byte_offset = 0
                for line_num, raw_line in enumerate(f, start=1):
                    line_offset = byte_offset
                    byte_offset += len(raw_line)
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    if not line.startswith("{"):
                        if self.log_format == "jsonl":
                            corrupt_entries.append((line_num, line_offset, line[:120]))
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        corrupt_entries.append((line_num, line_offset, line[:120]))
                        continue
                    if not isinstance(rec, dict):
                        corrupt_entries.append((line_num, line_offset, line[:120]))
                        continue
                    if rec.get("dry_run"):
                        continue
                    if "session_total" in rec:
                        last_total = float(rec["session_total"])
                    ev = rec.get("event")
                    key = rec.get("idempotency_key")
                    tool_name = rec.get("tool")
                    ts_str = rec.get("timestamp")
                    ep = None
                    if ts_str:
                        try:
                            ep = datetime.datetime.fromisoformat(ts_str).timestamp()
                        except Exception:
                            ep = None
                    if ev == "ALLOWED" and tool_name and float(rec.get("cost", 0.0)) > 0:
                        restored_tool_spent[tool_name] = restored_tool_spent.get(tool_name, 0.0) + float(rec["cost"])
                    if ep is not None:
                        if ev == "ALLOWED" and float(rec.get("cost", 0.0)) > 0:
                            if now - ep < 60.0:
                                recent_spends.append((ep, float(rec["cost"])))
                        if (
                            self.idempotency_window > 0
                            and ev in ("ALLOWED", "ATTEMPT_STARTED")
                            and key
                            and (now - ep < self.idempotency_window)
                        ):
                            restored_keys[key] = ep
                    if key:
                        if ev == "ATTEMPT_STARTED":
                            in_flight[key] = rec
                        elif ev in ("ATTEMPT_COMPLETED", "EXECUTION_ERROR", "RECONCILED"):
                            in_flight.pop(key, None)

            self.total_spent = last_total
            self.spend_history = recent_spends
            self.seen_idempotency_keys = restored_keys
            self.unresolved_attempts = dict(in_flight)
            for key in in_flight:
                self.seen_idempotency_keys[key] = float("inf")
            self.tool_spent = restored_tool_spent

            for line_num, line_offset, snippet in corrupt_entries:
                info = {"line": line_num, "byte_offset": line_offset, "snippet": snippet}
                self.corrupt_log_lines.append(info)
                msg = (
                    f"AgentGuard WARNING: Corrupt/torn JSONL record in '{self.log_file}' "
                    f"at line {line_num} (byte offset {line_offset}): {snippet}"
                )
                print(msg, file=sys.stderr)
                self._log(
                    "CORRUPT_LOG_LINE",
                    "log_hydration",
                    0.0,
                    f"Corrupt or torn JSONL line {line_num} at byte offset {line_offset}",
                    outcome="corrupt",
                    severity="high",
                )

            if self.reconcile_fn and in_flight:
                for key, rec in list(in_flight.items()):
                    try:
                        res = self.reconcile_fn(key, rec)
                    except Exception:
                        continue
                    if res is None:
                        continue
                    settlement_ref = rec.get("settlement_ref")
                    outcome = res
                    if isinstance(res, tuple) and len(res) == 2:
                        outcome, settlement_ref = res
                    self.reconcile_attempt(key, outcome, settlement_ref=settlement_ref)
        except Exception:
            pass

    def reconcile_attempt(self, idempotency_key, outcome, settlement_ref=None):
        rec = self.unresolved_attempts.get(idempotency_key, {})
        est_cost = float(rec.get("cost", 0.0))
        action_name = rec.get("action", idempotency_key)
        t_name = rec.get("tool") or self._extract_tool_name(action_name)
        att_id = rec.get("attempt_id")
        tr_id = rec.get("trace_id") or self.trace_id

        if outcome is False:
            self.total_spent = max(0.0, self.total_spent - est_cost)
            if t_name in self.tool_spent:
                self.tool_spent[t_name] = max(0.0, self.tool_spent[t_name] - est_cost)
            self.seen_idempotency_keys.pop(idempotency_key, None)
            self.unresolved_attempts.pop(idempotency_key, None)
            self._log(
                "RECONCILED",
                action_name,
                0.0,
                f"Unresolved attempt '{idempotency_key}' did not settle; released ${est_cost:.4f}",
                idempotency_key=idempotency_key,
                settlement_ref=settlement_ref,
                attempt_id=att_id,
                trace_id=tr_id,
                outcome="released",
                severity="info",
            )
            return True
        elif isinstance(outcome, (int, float)) and not isinstance(outcome, bool):
            actual = float(outcome)
            self.total_spent = max(0.0, self.total_spent + (actual - est_cost))
            if t_name in self.tool_spent:
                self.tool_spent[t_name] = max(0.0, self.tool_spent[t_name] + (actual - est_cost))
            if actual == 0.0:
                self.seen_idempotency_keys.pop(idempotency_key, None)
            self.unresolved_attempts.pop(idempotency_key, None)
            self._log(
                "RECONCILED",
                action_name,
                actual,
                f"Unresolved attempt '{idempotency_key}' settled at ${actual:.4f}",
                idempotency_key=idempotency_key,
                settlement_ref=settlement_ref,
                attempt_id=att_id,
                trace_id=tr_id,
                outcome="settled",
                severity="info",
            )
            return True
        elif outcome is True:
            self.unresolved_attempts.pop(idempotency_key, None)
            self._log(
                "RECONCILED",
                action_name,
                est_cost,
                f"Unresolved attempt '{idempotency_key}' confirmed settled (${est_cost:.4f})",
                idempotency_key=idempotency_key,
                settlement_ref=settlement_ref,
                attempt_id=att_id,
                trace_id=tr_id,
                outcome="settled",
                severity="info",
            )
            return True
        return False

    def _send_alert(self, message):
        if not self.webhook_url or self.dry_run:
            return
        try:
            payload = json.dumps({"text": message, "content": message}).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": "AgentGuard/1.1.10"},
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            print(f"Alert failed: {e}")

    def _log(
        self,
        status,
        action_name,
        amount,
        reason,
        idempotency_key=None,
        reversible_until=None,
        settlement_ref=None,
        attempt_id=None,
        trace_id=None,
        outcome=None,
        severity=None,
    ):
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        default_outcome, default_severity = EVENT_METADATA.get(status, ("unknown", "info"))
        final_outcome = outcome or default_outcome
        final_severity = severity or default_severity
        final_trace = trace_id or self.trace_id

        if self.log_format == "jsonl":
            record = {
                "schema_version": "1.1",
                "timestamp": timestamp,
                "event": status,
                "outcome": final_outcome,
                "severity": final_severity,
                "dry_run": self.dry_run,
                "session_id": self.session_id,
                "trace_id": final_trace,
                "tool": self._extract_tool_name(action_name),
                "action": action_name,
                "cost": round(float(amount), 6),
                "session_total": round(float(self.total_spent), 6),
                "reason": reason,
            }
            if self.agent_id is not None:
                record["agent_id"] = self.agent_id
            if self.delegated_by is not None:
                record["delegated_by"] = self.delegated_by
            if self.authorized_scope is not None:
                record["authorized_scope"] = self.authorized_scope
            if attempt_id is not None:
                record["attempt_id"] = attempt_id
            if idempotency_key is not None:
                record["idempotency_key"] = idempotency_key
            if reversible_until is not None:
                record["reversible_until"] = reversible_until
            if settlement_ref is not None:
                record["settlement_ref"] = settlement_ref
            entry = json.dumps(record) + "\n"
        else:
            mode = "DRY_RUN:" if self.dry_run else ""
            entry = (
                f"[{timestamp}] {mode}{status} | Action: {action_name} | "
                f"Cost: ${amount:.4f} | SessionTotal: ${self.total_spent:.4f} | {reason}\n"
            )
        with open(self.log_file, "a") as f:
            f.write(entry)
        if status in ("BLOCKED", "VERIFY_FAILED", "APPROVAL_DENIED", "EXECUTION_TIMEOUT", "CORRUPT_LOG_LINE", "KILLED"):
            self._send_alert(
                f"AgentGuard {status} | Action: {action_name} (${amount:.2f}) | "
                f"Spend: ${self.total_spent:.2f}/${self.max_total_spend:.2f} | Reason: {reason}"
            )

    def _derive_idempotency_key(self, action_name):
        return hashlib.sha256(action_name.encode("utf-8")).hexdigest()[:16]

    def _extract_tool_name(self, action_name):
        parts = action_name.split("(", 1)
        return parts.pop(0).strip()

    def kill(self, reason="Emergency stop triggered"):
        self.killed = True
        self.kill_reason = reason
        self._log("KILLED", "agent_kill_switch", 0.0, reason)

    def resume(self):
        self.killed = False
        self.kill_reason = None
        self._log("RESUMED", "agent_kill_switch", 0.0, "Kill switch cleared")

    def reset_session_spend(self):
        self.total_spent = 0.0
        self.spend_history = []
        self.tool_spent = {}

    def get_dry_run_summary(self):
        total_est = sum(item["estimated_cost"] for item in self.dry_run_plan)
        return {
            "total_planned_actions": len(self.dry_run_plan),
            "estimated_total_cost": round(total_est, 6),
            "actions": list(self.dry_run_plan),
        }

    def record_actual_cost(self, action_name, actual_cost, estimated_cost=0.0, idempotency_key=None):
        actual = float(actual_cost)
        est = float(estimated_cost)
        delta = actual - est
        self.total_spent = max(0.0, self.total_spent + delta)
        tool_name = self._extract_tool_name(action_name)
        if tool_name in self.tool_spent:
            self.tool_spent[tool_name] = max(0.0, self.tool_spent[tool_name] + delta)
        self._log(
            "COST_ADJUSTED",
            action_name,
            actual,
            f"Adjusted cost from ${est:.4f} to ${actual:.4f}",
            idempotency_key=idempotency_key,
        )

    def _record_dry_run(self, action_name, amount, idempotency_key=None, attempt_id=None, trace_id=None):
        entry = {
            "action": action_name,
            "tool": self._extract_tool_name(action_name),
            "estimated_cost": float(amount),
            "idempotency_key": idempotency_key,
            "attempt_id": attempt_id,
        }
        self.dry_run_plan.append(entry)
        self._log(
            "DRY_RUN_ALLOWED",
            action_name,
            amount,
            "Simulated execution allowed",
            idempotency_key=idempotency_key,
            attempt_id=attempt_id,
            trace_id=trace_id,
        )

    def check_action(
        self,
        action_name,
        amount=0,
        idempotency_key=None,
        reversible_until=None,
        settlement_ref=None,
        attempt_id=None,
        trace_id=None,
    ):
        amount = float(amount)
        now = time.time()
        tool_name = self._extract_tool_name(action_name)
        att_id = attempt_id or self._new_attempt_id()
        tr_id = trace_id or self.trace_id

        if self.killed:
            reason = f"Agent halted by kill switch: {self.kill_reason or 'manual halt'}"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
            return False

        if self.allowed_tools is not None and tool_name not in self.allowed_tools:
            reason = f"Tool '{tool_name}' is not in allowed_tools"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
            return False

        lower_action = action_name.lower()
        for word in self.blocked_words:
            if word.lower() in lower_action:
                reason = f"Action contains blocked keyword '{word}'"
                self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
                return False

        if idempotency_key and idempotency_key in self.unresolved_attempts:
            reason = f"Unresolved in-flight action '{idempotency_key}' requires reconciliation before retry"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
            return False

        if idempotency_key and self.idempotency_window > 0:
            last_seen = self.seen_idempotency_keys.get(idempotency_key)
            if last_seen is not None and (now - last_seen) < self.idempotency_window:
                reason = f"Duplicate action blocked within idempotency window ({self.idempotency_window}s)"
                self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
                return False

        self.call_timestamps = [t for t in self.call_timestamps if now - t < 60.0]
        if self.max_calls_per_minute is not None and len(self.call_timestamps) >= self.max_calls_per_minute:
            reason = f"Rate limit exceeded ({self.max_calls_per_minute} calls/min)"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
            return False

        if self.max_consecutive_repeats is not None and self.max_consecutive_repeats > 0:
            if len(self.recent_tool_names) >= self.max_consecutive_repeats:
                tail = self.recent_tool_names[-self.max_consecutive_repeats:]
                if all(t == tool_name for t in tail):
                    reason = f"Loop detected: '{tool_name}' called {self.max_consecutive_repeats} times consecutively"
                    self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
                    return False

        if self.max_spend is not None and amount > self.max_spend:
            reason = f"Single-action cost ${amount:.2f} exceeds max_spend ${self.max_spend:.2f}"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
            return False

        if self.max_total_spend is not None and (self.total_spent + amount) > self.max_total_spend:
            reason = f"Cumulative spend ${self.total_spent + amount:.2f} exceeds max_total_spend ${self.max_total_spend:.2f}"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
            return False

        if tool_name in self.tool_limits:
            current_tool_spend = self.tool_spent.get(tool_name, 0.0)
            if (current_tool_spend + amount) > self.tool_limits[tool_name]:
                reason = (
                    f"Per-tool spend cap exceeded for '{tool_name}': "
                    f"${current_tool_spend + amount:.2f} > ${self.tool_limits[tool_name]:.2f}"
                )
                self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
                return False

        if self.max_spend_per_minute is not None:
            self.spend_history = [(t, c) for (t, c) in self.spend_history if now - t < 60.0]
            window_spend = sum(c for (_, c) in self.spend_history)
            if (window_spend + amount) > self.max_spend_per_minute:
                reason = f"Rolling 60s spend ${window_spend + amount:.2f} exceeds max_spend_per_minute ${self.max_spend_per_minute:.2f}"
                self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
                return False

        if tool_name in self.require_approval_for or any(p in action_name for p in self.require_approval_for):
            if self.dry_run:
                self._record_dry_run(action_name, amount, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
                return True
            approved = False
            if self.approval_callback:
                try:
                    approved = bool(self.approval_callback(action_name, amount))
                except Exception:
                    approved = False
            if not approved:
                reason = f"Human approval required and denied for '{action_name}'"
                self._log("APPROVAL_DENIED", action_name, amount, reason, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
                raise ApprovalDeniedError(reason)

        if self.dry_run:
            self._record_dry_run(action_name, amount, idempotency_key=idempotency_key, attempt_id=att_id, trace_id=tr_id)
            return True

        self.total_spent += amount
        self.tool_spent[tool_name] = self.tool_spent.get(tool_name, 0.0) + amount
        self.call_timestamps.append(now)
        self.spend_history.append((now, amount))
        self.recent_tool_names.append(tool_name)
        if idempotency_key and self.idempotency_window > 0:
            self.seen_idempotency_keys[idempotency_key] = now

        self._log(
            "ALLOWED",
            action_name,
            amount,
            "OK",
            idempotency_key=idempotency_key,
            reversible_until=reversible_until,
            settlement_ref=settlement_ref,
            attempt_id=att_id,
            trace_id=tr_id,
        )
        return True

    def protect(
        self,
        cost=0,
        cost_fn=None,
        verify_fn=None,
        reversible_until=None,
        settlement_ref=None,
        idempotency_key_fn=None,
        pass_idempotency_key=False,
    ):
        def decorator(func):
            sig = inspect.signature(func)
            accepts_idem_kwarg = "idempotency_key" in sig.parameters
            verify_params = len(inspect.signature(verify_fn).parameters) if verify_fn else 0

            def wrapper(*args, **kwargs):
                action_name = f"{func.__name__}(args={args}, kwargs={kwargs})"
                est_cost = float(cost_fn(*args, **kwargs)) if cost_fn else float(cost)
                key = (
                    str(idempotency_key_fn(*args, **kwargs))
                    if idempotency_key_fn is not None
                    else self._derive_idempotency_key(action_name)
                )
                att_id = self._new_attempt_id()
                tr_id = self.trace_id

                if not self.check_action(
                    action_name,
                    amount=est_cost,
                    idempotency_key=key,
                    reversible_until=reversible_until,
                    settlement_ref=settlement_ref,
                    attempt_id=att_id,
                    trace_id=tr_id,
                ):
                    raise PermissionError(f"AgentGuard blocked action: {action_name}")

                if self.dry_run:
                    return {"dry_run": True, "action": action_name, "estimated_cost": est_cost}

                call_kwargs = dict(kwargs)
                if (accepts_idem_kwarg or pass_idempotency_key) and "idempotency_key" not in call_kwargs:
                    call_kwargs["idempotency_key"] = key

                self._log(
                    "ATTEMPT_STARTED",
                    action_name,
                    est_cost,
                    "Dispatching tool call",
                    idempotency_key=key,
                    settlement_ref=settlement_ref,
                    attempt_id=att_id,
                    trace_id=tr_id,
                )
                try:
                    result = func(*args, **call_kwargs)
                except TimeoutError as e:
                    self._log(
                        "EXECUTION_TIMEOUT",
                        action_name,
                        est_cost,
                        f"Upstream call timed out (ambiguous network outcome—verify before retry): {e}",
                        idempotency_key=key,
                        settlement_ref=settlement_ref,
                        attempt_id=att_id,
                        trace_id=tr_id,
                    )
                    raise
                except Exception as e:
                    self._log(
                        "EXECUTION_ERROR",
                        action_name,
                        est_cost,
                        f"Tool raised exception: {e}",
                        idempotency_key=key,
                        settlement_ref=settlement_ref,
                        attempt_id=att_id,
                        trace_id=tr_id,
                    )
                    raise

                if verify_fn:
                    verified = verify_fn(result) if verify_params <= 1 else verify_fn(result, *args, **kwargs)
                    if not verified:
                        reason = f"Post-action verification failed for '{action_name}'"
                        self._log(
                            "VERIFY_FAILED",
                            action_name,
                            est_cost,
                            reason,
                            idempotency_key=key,
                            settlement_ref=settlement_ref,
                            attempt_id=att_id,
                            trace_id=tr_id,
                        )
                        raise VerificationError(reason)

                self._log(
                    "ATTEMPT_COMPLETED",
                    action_name,
                    est_cost,
                    "Completed",
                    idempotency_key=key,
                    settlement_ref=settlement_ref,
                    attempt_id=att_id,
                    trace_id=tr_id,
                )
                return result

            return wrapper

        return decorator

    def guard_openai_tool_call(self, tool_call, cost_map=None, default_cost=0):
        cost_map = cost_map or {}
        func_name = tool_call.get("function", {}).get("name", "unknown_tool")
        raw_args = tool_call.get("function", {}).get("arguments", "{}")
        action_name = f"{func_name}({raw_args})"
        amount = cost_map.get(func_name, default_cost)
        key = self._derive_idempotency_key(action_name)
        return self.check_action(action_name, amount=amount, idempotency_key=key)
