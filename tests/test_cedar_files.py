"""Checks for infra/cedar/*.cedar: each file parses, the set is complete, and merges to main stay forbidden."""

from pathlib import Path

import pytest

from pr_steward.config import CEDAR_DIR, load_cedar_policies, load_rules
from pr_steward.policy import PolicyEngine

CEDAR_FILES = sorted(p.name for p in Path(CEDAR_DIR).glob("*.cedar"))
EXPECTED_FILES = [
    "guardrails.cedar",
    "merge-forbids.cedar",
    "merge-permits.cedar",
    "path-forbids.cedar",
    "read-permits.cedar",
]


def good_merge_ctx(**overrides):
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


def test_expected_cedar_files_exist():
    assert CEDAR_FILES == EXPECTED_FILES


@pytest.mark.parametrize("name", EXPECTED_FILES)
def test_each_cedar_file_parses_on_its_own(name):
    text = (Path(CEDAR_DIR) / name).read_text(encoding="utf-8")
    engine = PolicyEngine(text)
    assert engine.policies, f"{name} has no policies"


def test_concatenated_rules_match_the_files():
    rules = load_rules()
    assert rules["cedar_policies"] == load_cedar_policies()
    engine = PolicyEngine(rules["cedar_policies"])
    ids = [p.policy_id for p in engine.policies]
    assert len(ids) == len(set(ids)), "policy ids must be unique across files"


def test_rules_yaml_no_longer_holds_cedar_text():
    raw = (Path(CEDAR_DIR).parents[1] / "rules.yaml").read_text(encoding="utf-8")
    assert "cedar_policies: |" not in raw
    assert 'permit (principal' not in raw


def test_merge_to_main_is_forbidden_by_the_cedar_files():
    engine = PolicyEngine(load_rules()["cedar_policies"])
    d = engine.authorize("merge", good_merge_ctx(base="main", into="main", approvals=5))
    assert not d.allowed
    assert d.layer == "cedar"
    assert "forbid-merge-protected-branch" in d.reason


def test_merge_to_dev_is_still_permitted_by_the_cedar_files():
    engine = PolicyEngine(load_rules()["cedar_policies"])
    assert engine.authorize("merge", good_merge_ctx()).allowed
