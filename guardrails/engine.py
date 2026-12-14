"""Runtime checks that bound what an agent may do."""
import time
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Policy:
    allowed_tools: frozenset
    approval_required: frozenset = frozenset()
    max_actions: int = 20
    max_seconds: float = 300.0


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


@dataclass
class Guard:
    policy: Policy
    clock: callable = time.monotonic
    audit_log: list = field(default_factory=list)

    def __post_init__(self):
        self._started = self.clock()
        self._used = 0

    def check(self, tool, approved=False):
        decision = self._decide(tool, approved)
        if decision.allowed:
            self._used += 1
        self.audit_log.append((tool, decision.allowed, decision.reason))
        return decision

    def _decide(self, tool, approved):
        if tool not in self.policy.allowed_tools:
            return Decision(False, "tool not allowed")
        if self._used >= self.policy.max_actions:
            return Decision(False, "action budget exhausted")
        if self.clock() - self._started > self.policy.max_seconds:
            return Decision(False, "time budget exhausted")
        if tool in self.policy.approval_required and not approved:
            return Decision(False, "human approval required")
        return Decision(True, "ok")

    def run(self, tool, func, *args, approved=False, **kwargs):
        """Run func only if the policy allows the tool."""
        decision = self.check(tool, approved)
        if not decision.allowed:
            raise PermissionError(f"{tool}: {decision.reason}")
        return func(*args, **kwargs)
