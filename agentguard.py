import datetime
import hashlib
import inspect
import json
import os
import sys
import time
import urllib.request


class VerificationError(Exception):
    pass


class ApprovalDeniedError(PermissionError):
    pass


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
        self.blocked_words = ["delete_database", "drop_table", "transfer_all_money", "rm -rf"]
        if custom_blocked:
            self.blocked_words.extend(custom_blocked)

        if self.persist_state:
            self._hydrate_from_log()

    def _hydrate_from_log(self):
        if not self.log_file or not os.path.exists(self.log_file):
            return
        now = time.time()
        last_total = 0.0
        recent_spends = []
        restored_keys = {}
        in_flight = {}
        corrupt_entries = []
        byte_offset = 0
        try:
            with open(self.log_file, "r", encoding="utf-8", errors="replace") as f:
                for line_no, raw_line in enumerate(f, start=1):
                    line_bytes = len(raw_line.encode("utf-8", errors="replace"))
                    line = raw_line.strip()
                    if not line:
                        byte_offset += line_bytes
                        continue
                    if not line.startswith("{"):
                        if self.log_format == "jsonl":
                            corrupt_entries.append({
                                "line": line_no,
                                "byte_offset": byte_offset,
                                "preview": line[:120],
                                "reason": "Non-JSON line in JSONL audit log",
                            })
                        byte_offset += line_bytes
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception as e:
                        corrupt_entries.append({
                            "line": line_no,
                            "byte_offset": byte_offset,
                            "preview": line[:120],
                            "reason": f"Malformed JSONL record: {e}",
                        })
                        byte_offset += line_bytes
                        continue
                    byte_offset += line_bytes
                    if rec.get("dry_run"):
                        continue
                    if "session_total" in rec:
                        last_total = float(rec["session_total"])
                    ev = rec.get("event")
                    key = rec.get("idempotency_key")
                    ts_str = rec.get("timestamp")
                    ep = None
                    if ts_str:
                        try:
                            ep = datetime.datetime.fromisoformat(ts_str).timestamp()
                        except Exception:
                            ep = None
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
            self.corrupt_log_lines = corrupt_entries
            for key in in_flight:
                self.seen_idempotency_keys[key] = float("inf")

            for item in corrupt_entries:
                msg = (
                    f"Corrupt/torn JSONL record at line {item['line']} "
                    f"(byte offset {item['byte_offset']}): {item['reason']} | preview={item['preview']!r}"
                )
                print(f"WARNING! {msg}", file=sys.stderr)
                self._log("CORRUPT_LOG_LINE", "hydrate_from_log", 0.0, msg)

            if self.reconcile_fn and in_flight:
                for key, rec in list(in_flight.items()):
                    est_cost = float(rec.get("cost", 0.0))
                    action_name = rec.get("action", key)
                    try:
                        outcome = self.reconcile_fn(key, rec)
                    except Exception:
                        continue
                    if outcome is False:
                        self.total_spent = max(0.0, self.total_spent - est_cost)
                        self.seen_idempotency_keys.pop(key, None)
                        self.unresolved_attempts.pop(key, None)
                        self._log(
                            "RECONCILED",
                            action_name,
                            0.0,
                            f"Unresolved attempt '{key}' did not settle; released ${est_cost:.4f}",
                            idempotency_key=key,
                        )
                    elif isinstance(outcome, (int, float)) and not isinstance(outcome, bool):
                        actual = float(outcome)
                        self.total_spent = max(0.0, self.total_spent + (actual - est_cost))
                        if actual == 0.0:
                            self.seen_idempotency_keys.pop(key, None)
                        self.unresolved_attempts.pop(key, None)
                        self._log(
                            "RECONCILED",
                            action_name,
                            actual,
                            f"Unresolved attempt '{key}' settled at ${actual:.4f}",
                            idempotency_key=key,
                        )
                    elif outcome is True:
                        self.unresolved_attempts.pop(key, None)
                        self._log(
                            "RECONCILED",
                            action_name,
                            est_cost,
                            f"Unresolved attempt '{key}' confirmed settled (${est_cost:.4f})",
                            idempotency_key=key,
                        )
        except Exception:
            pass

    def _send_alert(self, message):
        if not self.webhook_url or self.dry_run:
            return
        try:
            payload = json.dumps({"text": message, "content": message}).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": "AgentGuard/1.1.8"},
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
    ):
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
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(entry)
        if status in ("BLOCKED", "VERIFY_FAILED", "APPROVAL_DENIED", "EXECUTION_TIMEOUT", "CORRUPT_LOG_LINE"):
            self._send_alert(
                f"AgentGuard {status} | Action: {action_name} (${amount:.2f}) | Spend: ${self.total_spent:.2f}/${self.max_total_spend:.2f} | Reason: {reason}"
            )

    def _derive_idempotency_key(self, action_name):
        return hashlib.sha256(action_name.encode("utf-8")).hexdigest()[:16]

    def _extract_tool_name(self, action_name):
        parts = action_name.split("(", 1)
        return parts.pop(0).strip()

    def reset_session_spend(self):
        self.total_spent = 0.0
        self.spend_history = []
        self.dry_run_plan = []

    def get_dry_run_summary(self):
        projected = sum(item["cost"] for item in self.dry_run_plan if item["would_allow"])
        return {
            "total_actions_evaluated": len(self.dry_run_plan),
            "projected_spend": round(projected, 4),
            "steps": self.dry_run_plan,
        }

    def record_actual_cost(self, action_name, estimated_cost, actual_cost):
        diff = actual_cost - estimated_cost
        self.total_spent = max(0.0, self.total_spent + diff)
        self._log(
            "RECONCILED",
            action_name,
            actual_cost,
            f"Adjusted from est ${estimated_cost:.4f} to actual ${actual_cost:.4f}",
        )

    def reconcile_attempt(self, key, outcome=False):
        rec = self.unresolved_attempts.pop(key, None)
        if not rec:
            return False
        est_cost = float(rec.get("cost", 0.0))
        action_name = rec.get("action", key)
        if outcome is False:
            self.total_spent = max(0.0, self.total_spent - est_cost)
            self.seen_idempotency_keys.pop(key, None)
            self._log(
                "RECONCILED",
                action_name,
                0.0,
                f"Unresolved attempt '{key}' did not settle; released ${est_cost:.4f}",
                idempotency_key=key,
            )
        elif isinstance(outcome, (int, float)) and not isinstance(outcome, bool):
            actual = float(outcome)
            self.total_spent = max(0.0, self.total_spent + (actual - est_cost))
            if actual == 0.0:
                self.seen_idempotency_keys.pop(key, None)
            self._log(
                "RECONCILED",
                action_name,
                actual,
                f"Unresolved attempt '{key}' settled at ${actual:.4f}",
                idempotency_key=key,
            )
        else:
            self._log(
                "RECONCILED",
                action_name,
                est_cost,
                f"Unresolved attempt '{key}' confirmed settled (${est_cost:.4f})",
                idempotency_key=key,
            )
        return True

    def _record_dry_run(self, action_name, amount, would_allow, reason):
        if self.dry_run:
            self.dry_run_plan.append({
                "action": action_name,
                "cost": amount,
                "would_allow": would_allow,
                "reason": reason,
            })

    def check_action(self, action_name, amount=0, idempotency_key=None, reversible_until=None, settlement_ref=None):
        now = time.time()
        tool_name = self._extract_tool_name(action_name)

        if self.allowed_tools is not None and tool_name not in self.allowed_tools:
            reason = f"Tool '{tool_name}' is not in allowed_tools allowlist"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=idempotency_key)
            self._record_dry_run(action_name, amount, False, reason)
            print(f"BLOCKED! {reason}")
            return False

        key = idempotency_key or self._derive_idempotency_key(action_name)
        if key in self.unresolved_attempts:
            reason = f"Unresolved in-flight attempt blocked (key '{key}' awaiting reconciliation)"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=key)
            self._record_dry_run(action_name, amount, False, reason)
            print(f"BLOCKED! {reason}")
            return False

        if self.idempotency_window > 0:
            self.seen_idempotency_keys = {
                k: ts for k, ts in self.seen_idempotency_keys.items()
                if now - ts < self.idempotency_window
            }
            if key in self.seen_idempotency_keys:
                reason = f"Duplicate action blocked (key '{key}' within {self.idempotency_window}s)"
                self._log("BLOCKED", action_name, amount, reason, idempotency_key=key)
                self._record_dry_run(action_name, amount, False, reason)
                print(f"BLOCKED! {reason}")
                return False

        if self.max_consecutive_repeats > 0:
            trailing_repeats = 0
            for prev_tool in reversed(self.recent_tool_names):
                if prev_tool == tool_name:
                    trailing_repeats += 1
                else:
                    break
            if trailing_repeats >= self.max_consecutive_repeats:
                reason = f"Consecutive loop detected ('{tool_name}' called {trailing_repeats + 1} times in a row)"
                self._log("BLOCKED", action_name, amount, reason, idempotency_key=key)
                self._record_dry_run(action_name, amount, False, reason)
                print(f"BLOCKED! {reason}")
                return False

        self.call_timestamps = [t for t in self.call_timestamps if now - t < 60]
        if len(self.call_timestamps) >= self.max_calls_per_minute:
            reason = f"Rate limit exceeded ({self.max_calls_per_minute} calls/min)"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=key)
            self._record_dry_run(action_name, amount, False, reason)
            print(f"BLOCKED! {reason}")
            return False

        if self.max_spend_per_minute is not None:
            self.spend_history = [(ts, cost) for ts, cost in self.spend_history if now - ts < 60]
            window_spend = sum(cost for _, cost in self.spend_history)
            if (window_spend + amount) > self.max_spend_per_minute:
                reason = f"Spend velocity ${window_spend + amount:.2f}/min exceeds ${self.max_spend_per_minute:.2f}/min cap"
                self._log("BLOCKED", action_name, amount, reason, idempotency_key=key)
                self._record_dry_run(action_name, amount, False, reason)
                print(f"BLOCKED! {reason}")
                return False

        for word in self.blocked_words:
            if word in action_name.lower():
                reason = f"Blocked dangerous keyword '{word}'"
                self._log("BLOCKED", action_name, amount, reason, idempotency_key=key)
                self._record_dry_run(action_name, amount, False, reason)
                print(f"BLOCKED! {reason}")
                return False

        if amount > self.max_spend:
            reason = f"Cost ${amount} exceeds single-action ${self.max_spend} limit"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=key)
            self._record_dry_run(action_name, amount, False, reason)
            print(f"BLOCKED! {reason}")
            return False

        if (self.total_spent + amount) > self.max_total_spend:
            reason = f"Total spend ${self.total_spent + amount:.2f} exceeds session ${self.max_total_spend} limit"
            self._log("BLOCKED", action_name, amount, reason, idempotency_key=key)
            self._record_dry_run(action_name, amount, False, reason)
            print(f"BLOCKED! {reason}")
            return False

        if any(req in tool_name or req in action_name for req in self.require_approval_for):
            if not self.dry_run:
                if not self.approval_callback or not self.approval_callback(action_name, amount):
                    reason = f"Human approval denied or missing for '{action_name}'"
                    self._log("APPROVAL_DENIED", action_name, amount, reason, idempotency_key=key)
                    return False

        if self.dry_run:
            self.recent_tool_names.append(tool_name)
            self.call_timestamps.append(now)
            self._log("ALLOWED", action_name, amount, "DRY_RUN_PREVIEW", idempotency_key=key)
            self._record_dry_run(action_name, amount, True, "DRY_RUN_PREVIEW")
            return True

        self.total_spent += amount
        self.call_timestamps.append(now)
        self.spend_history.append((now, amount))
        self.recent_tool_names.append(tool_name)
        if self.idempotency_window > 0:
            self.seen_idempotency_keys[key] = now

        self._log(
            "ALLOWED",
            action_name,
            amount,
            "OK",
            idempotency_key=key,
            reversible_until=reversible_until,
            settlement_ref=settlement_ref,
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

                if not self.check_action(
                    action_name,
                    amount=est_cost,
                    idempotency_key=key,
                    reversible_until=reversible_until,
                    settlement_ref=settlement_ref,
                ):
                    raise PermissionError(f"AgentGuard blocked action: {action_name}")

                if self.dry_run:
                    return {"dry_run": True, "action": action_name, "estimated_cost": est_cost}

                call_kwargs = dict(kwargs)
                if (accepts_idem_kwarg or pass_idempotency_key) and "idempotency_key" not in call_kwargs:
                    call_kwargs["idempotency_key"] = key

                self._log("ATTEMPT_STARTED", action_name, est_cost, "Dispatching tool call", idempotency_key=key)
                try:
                    result = func(*args, **call_kwargs)
                except TimeoutError as e:
                    self._log(
                        "EXECUTION_TIMEOUT",
                        action_name,
                        est_cost,
                        f"Upstream call timed out (ambiguous network outcome—verify before retry): {e}",
                        idempotency_key=key,
                    )
                    raise
                except Exception as e:
                    self._log(
                        "EXECUTION_ERROR",
                        action_name,
                        est_cost,
                        f"Tool raised exception: {e}",
                        idempotency_key=key,
                    )
                    raise

                if verify_fn:
                    verified = verify_fn(result) if verify_params <= 1 else verify_fn(result, *args, **kwargs)
                    if not verified:
                        reason = f"Post-action verification failed for '{action_name}'"
                        self._log("VERIFY_FAILED", action_name, est_cost, reason, idempotency_key=key)
                        raise VerificationError(reason)

                self._log("ATTEMPT_COMPLETED", action_name, est_cost, "Completed", idempotency_key=key)
                return result
            return wrapper
        return decorator

    def guard_openai_tool_call(self, tool_call, cost_map=None, default_cost=0):
        cost_map = cost_map or {}
        func_name = tool_call.get("function", {}).get("name", "unknown_tool")
        raw_args = tool_call.get("function", {}).get("arguments", "{}")
        action_name = f"{func_name}({raw_args})"
        amount = cost_map.get(func_name, default_cost)
        return self.check_action(action_name, amount=amount)
