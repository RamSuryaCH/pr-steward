import pytest

from pr_steward.config import load_rules
from pr_steward.policy import PolicyEngine, PolicyParseError

RULES = load_rules()


@pytest.fixture(scope="module")
def engine() -> PolicyEngine:
    return PolicyEngine(RULES["cedar_policies"])


def good_ctx(**overrides):
    ctx = {
        "pr_exists": True,
        "base": "dev",
        "into": "dev",
        "ci": "success",
        "approvals": 2,
        "diff_lines": 42,
        "human_confirmed": True,
        "injection_flagged": False,
        "path_protected": False,
        "has_protected_path": False,
    }
    ctx.update(overrides)
    return ctx


def test_control_case_is_permitted(engine):
    d = engine.authorize("merge", good_ctx())
    assert d.allowed and d.policy_ids


@pytest.mark.parametrize(
    "overrides",
    [
        {"base": "main", "into": "main"},
        {"base": "master", "into": "master"},
        {"into": "main"},  # target mismatch and protected target
        {"ci": "pending"},
        {"ci": "failure"},
        {"approvals": 1},
        {"approvals": 0},
        {"human_confirmed": False},
        {"diff_lines": 1001},
        {"injection_flagged": True},
        {"has_protected_path": True},
    ],
)
def test_merge_denied_when_any_gate_fails(engine, overrides):
    d = engine.authorize("merge", good_ctx(**overrides))
    assert not d.allowed
    assert d.layer == "cedar"


def test_forbid_wins_over_permit(engine):
    # Every permit condition holds, but the PR is flagged, so the forbid must win.
    d = engine.authorize("merge", good_ctx(injection_flagged=True))
    assert not d.allowed
    assert "forbid-injection-flagged" in d.reason


def test_merge_to_main_never_permitted(engine):
    d = engine.authorize("merge", good_ctx(base="main", into="main", approvals=5))
    assert not d.allowed


def test_confirm_merge_forbidden_for_main(engine):
    assert not engine.authorize("confirm_merge", good_ctx(base="main", into="main")).allowed


def test_protected_path_edit_forbidden(engine):
    assert not engine.authorize("update_file", {"path_protected": True}).allowed


def test_merge_forbidden_when_pr_touches_protected_path(engine):
    d = engine.authorize("merge", good_ctx(has_protected_path=True))
    assert not d.allowed
    assert "forbid-merge-protected-paths" in d.reason
    assert not engine.authorize("confirm_merge", good_ctx(has_protected_path=True)).allowed


def test_default_deny_for_unknown_action(engine):
    d = engine.authorize("read_env", {})
    assert not d.allowed
    assert "default deny" in d.reason


def test_reads_and_comments_permitted(engine):
    for action in ("get_pr", "get_diff", "get_ci", "get_file", "comment", "label"):
        assert engine.authorize(action, {}).allowed, action


def test_missing_attribute_makes_policy_not_apply(engine):
    # No `base` key: the permit cannot match, so the call is denied by default.
    ctx = good_ctx()
    del ctx["base"]
    assert not engine.authorize("merge", ctx).allowed


def test_parser_supports_has_and_comments():
    eng = PolicyEngine(
        """
        // comment line
        @id("p1") permit (principal, action == Action::"x", resource)
          when { context has flag && context.flag == true };
        """
    )
    assert eng.authorize("x", {"flag": True}).allowed
    assert not eng.authorize("x", {}).allowed
    assert not eng.authorize("x", {"flag": "true"}).allowed  # type-strict equality


def test_parser_rejects_garbage():
    with pytest.raises(PolicyParseError):
        PolicyEngine("allow (principal, action, resource);")
