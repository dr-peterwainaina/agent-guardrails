import pytest
from guardrails import Guard, Policy

POLICY = Policy(frozenset({"read", "deploy"}), frozenset({"deploy"}), max_actions=2, max_seconds=10)


def test_unknown_tool_is_denied():
    assert not Guard(POLICY).check("delete_database").allowed


def test_sensitive_tool_needs_approval():
    guard = Guard(POLICY)
    assert guard.check("deploy").reason == "human approval required"
    assert guard.check("deploy", approved=True).allowed


def test_action_budget():
    guard = Guard(POLICY)
    assert guard.check("read").allowed
    assert guard.check("read").allowed
    assert guard.check("read").reason == "action budget exhausted"


def test_time_budget():
    now = [0.0]
    guard = Guard(POLICY, clock=lambda: now[0])
    now[0] = 11.0
    assert guard.check("read").reason == "time budget exhausted"


def test_denied_call_never_runs_and_is_logged():
    calls = []
    guard = Guard(POLICY)
    with pytest.raises(PermissionError):
        guard.run("drop", calls.append, 1)
    assert calls == []
    assert guard.audit_log == [("drop", False, "tool not allowed")]
