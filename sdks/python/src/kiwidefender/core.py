"""Cooperative authorization, not authentication, payload inspection or a sandbox."""
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
import asyncio
import os
import threading
import time
from typing import TypeVar
from ._policy import ConfigurationError, integer, label, operation, parse_policy

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class Principal:
    """Populate from verified authentication/delegation; never model/client claims."""
    tenant: str
    subject: str
    scopes: tuple[str, ...]
    expires_at: int
    agent: str = ""
    credential: str = ""

    def __post_init__(self):
        if type(self.scopes) in (tuple, list):
            object.__setattr__(self, "scopes", tuple(self.scopes))


@dataclass(frozen=True, slots=True)
class Input:
    principal: Principal
    target_tenant: str
    operation: str
    action: str
    resource: str


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool = False
    status: int = 503
    outcome: str = "unavailable"
    reason: str = "policy_unavailable"
    generation: int = 0
    rule_id: str = ""
    retry_after: int = 0


class DeniedError(PermissionError):
    def __init__(self, decision: Decision):
        super().__init__("KiwiDefender denied protected operation")
        self.decision = decision


class Defender:
    """Thread-safe per-process policy/rate state. No implicit task-local authority."""
    def __init__(self, application: str, *, clock: Callable[[], int] | None = None):
        if not label(application) or (clock is not None and not callable(clock)):
            raise ConfigurationError("invalid application or clock")
        self._application = application
        self._clock = clock if clock is not None else lambda: int(time.time())
        self._pid = os.getpid()
        self._lock = threading.Lock()
        self._policy = None
        self._buckets = {}
        self._events = []
        self._dropped = 0

    def activate(self, raw: str | bytes) -> None:
        if os.getpid() != self._pid:
            raise ConfigurationError("reconstruct engine after fork")
        p = parse_policy(raw, self._application)
        with self._lock:
            try:
                now = self._clock()
            except Exception:
                raise ConfigurationError("clock unavailable") from None
            if not integer(now) or now < p["not_before"] or now >= p["expires_at"]:
                raise ConfigurationError("policy outside validity window")
            if self._policy is not None:
                if p["generation"] <= self._policy["generation"]:
                    raise ConfigurationError("policy generation must increase")
                if p["rate"] != self._policy["rate"]:
                    self._buckets = {}
            self._policy = p

    @property
    def dropped_events(self) -> int:
        if os.getpid() != self._pid:
            return 0
        with self._lock:
            return self._dropped

    def drain_events(self) -> list[Decision]:
        if os.getpid() != self._pid:
            return []
        with self._lock:
            events, self._events = self._events, []
            return events

    def decide(self, value: Input) -> Decision:
        # Do not touch inherited locks or treat copied budgets as current state.
        if os.getpid() != self._pid:
            return Decision(reason="worker_reinitialization_required")
        with self._lock:
            d = self._evaluate(value)
            if len(self._events) < 1024:
                self._events.append(d)
            else:
                self._dropped += 1
            return d

    def _evaluate(self, value):
        s = self._policy
        if s is None:
            return Decision()
        g = s["generation"]
        try:
            now = self._clock()
        except Exception:
            return Decision(generation=g)
        if not integer(now) or not s["not_before"] <= now < s["expires_at"]:
            return Decision(generation=g)
        p = value.principal if type(value) is Input else None
        if (type(p) is not Principal or not label(p.tenant) or not label(p.subject)
                or (p.agent not in (None, "") and not label(p.agent))
                or (p.credential not in (None, "") and not label(p.credential))
                or type(p.scopes) is not tuple or len(p.scopes) > 64
                or not all(label(x) for x in p.scopes)):
            return Decision(status=401, outcome="blocked", reason="identity_required", generation=g)
        if not integer(p.expires_at) or now >= p.expires_at:
            return Decision(status=401, outcome="blocked", reason="identity_expired", generation=g)
        if not operation(value.operation) or not all(label(x) for x in (value.action, value.resource, value.target_tenant)):
            return Decision(status=403, outcome="blocked", reason="invalid_operation", generation=g)
        def deny(reason, rule="", status=403, retry=0):
            if s["mode"] == "observe":
                return Decision(True, 200, "would_block", reason, g, rule)
            return Decision(False, status, "blocked", reason, g, rule, retry)
        if value.target_tenant != p.tenant:
            return deny("tenant_mismatch")
        for kind, identifier in (("subject", p.subject), ("agent", p.agent), ("credential", p.credential)):
            if (p.tenant, kind, identifier) in s["blocked"]:
                return deny("identity_blocked")
        allow = ""
        for r in s["rules"].get((value.operation, value.action, value.resource), ()):
            if r["effect"] == "deny":
                return deny("rule_denied", r["id"])
            if not allow and r["scope"] in p.scopes:
                allow = r["id"]
        if not allow:
            return deny("no_matching_allow")
        key, rate = (p.tenant, p.subject), s["rate"]
        if key not in self._buckets and len(self._buckets) >= rate["max_subjects"]:
            self._buckets = {k: b for k, b in self._buckets.items() if now < b[0] + rate["window_seconds"]}
            if len(self._buckets) >= rate["max_subjects"]:
                return Decision(reason="limiter_capacity", generation=g)
        start, count = self._buckets.get(key, (now, 0))
        if now >= start + rate["window_seconds"]:
            start, count = now, 0
        if now < start:
            return Decision(reason="clock_regressed", generation=g)
        if count >= rate["limit"]:
            return deny("rate_limited", status=429, retry=start + rate["window_seconds"] - now)
        self._buckets[key] = start, count + 1
        return Decision(True, 200, "allowed", "rule_allowed", g, allow)

    def guard(self, value: Input, callback: Callable[[], T]) -> T:
        """Bind the resource to this callback and constrain arguments in the app."""
        if not callable(callback):
            raise TypeError("callback required")
        d = self.decide(replace(value, operation="tool.call", action="invoke"))
        if not d.allowed:
            raise DeniedError(d)
        return callback()

    async def guard_async(self, value: Input, callback: Callable[[], Awaitable[T]]) -> T:
        """Pass a factory, not an already-running Task. Check occurs when awaited."""
        task = asyncio.current_task()
        if task is not None and task.cancelling():
            raise asyncio.CancelledError()
        if not callable(callback):
            raise TypeError("async callback factory required")
        d = self.decide(replace(value, operation="tool.call", action="invoke"))
        if not d.allowed:
            raise DeniedError(d)
        return await callback()
