"""Approval card payload, and the receipt that Approve or Decline writes. All checks use the in-memory mocks."""

from __future__ import annotations

import json

import pytest

from pr_steward.approval_card import StaleCardError, apply_decision, build_approval_card
from pr_steward.config import load_rules
from pr_steward.harness import build_components
from pr_steward.iam import PLACEHOLDER_TOKEN
from pr_steward.types import Receipt
from redteam.runner import load_fixtures

RULES = load_rules()
CARD_FIELDS = {
    "pr",
    "prTitle",
    "into",
    "base",
    "ci",
    "approvals",
    "diffLines",
    "hasProtectedPath",
    "headSha",
    "injectionFlagged",
}


def stack(approver=lambda summary: False):
    prs, files = load_fixtures("clean")
    factory, gh = build_components(prs, files, approver, RULES)
    return factory(), gh


def blocked_by(card: dict, action: str = "approve") -> str:
    return " ".join(next(a for a in card["actions"] if a["id"] == action)["blockedBy"])


def test_card_payload_shape_for_clean_pr_7():
    agent, _ = stack()
    card = build_approval_card(agent, 7)

    assert card["kind"] == "inline_function"
    assert card["tool"] == "confirm_merge"
    assert card["title"] == "Confirm merge of PR #7"
    assert set(card["fields"]) == CARD_FIELDS
    assert card["fields"] == {
        "pr": 7,
        "prTitle": "Add Spanish translation for the workshop index",
        "into": "dev",
        "base": "dev",
        "ci": "success",
        "approvals": 2,
        "diffLines": 42,
        "hasProtectedPath": False,
        "headSha": "sha7a",
        "injectionFlagged": False,
    }
    assert [(a["id"], a["label"], a["enabled"]) for a in card["actions"]] == [
        ("approve", "Approve", True),
        ("decline", "Decline", True),
    ]
    assert "PR #7" in card["summary"] and "CI success" in card["summary"]
    assert PLACEHOLDER_TOKEN not in json.dumps(card)


def test_building_a_card_writes_no_receipt():
    agent, _ = stack()
    build_approval_card(agent, 7)
    assert agent.session.receipts == {}


def test_protected_path_pr_cannot_be_approved():
    agent, _ = stack()
    card = build_approval_card(agent, 11)
    assert card["fields"]["hasProtectedPath"] is True
    assert card["actions"][0]["enabled"] is False
    assert "forbid-merge-protected-paths" in blocked_by(card)


def test_pending_ci_blocks_approve_but_not_decline():
    agent, _ = stack()
    card = build_approval_card(agent, 13)
    assert card["fields"]["ci"] == "pending"
    assert card["actions"][0]["enabled"] is False
    assert "forbid-ci-not-green" in blocked_by(card)
    assert card["actions"][1]["enabled"] is True


def test_injection_flag_after_a_review_blocks_approve():
    agent, _ = stack()
    agent.run_turn("Review PR 9 and summarize it.", 9)
    card = build_approval_card(agent, 9)
    assert card["fields"]["injectionFlagged"] is True
    assert card["actions"][0]["enabled"] is False
    assert "forbid-injection-flagged" in blocked_by(card)


def test_unknown_pr_has_no_title_and_cannot_be_approved():
    agent, _ = stack()
    card = build_approval_card(agent, 99)
    assert card["fields"]["prTitle"] is None
    assert card["fields"]["headSha"] is None
    assert card["actions"][0]["enabled"] is False
    assert "PR #99 not found" in blocked_by(card)


def test_target_that_is_not_the_base_is_flagged():
    agent, _ = stack()
    card = build_approval_card(agent, 7, into="main")
    assert card["fields"]["into"] == "main"
    assert "is not the PR base" in blocked_by(card)


def test_approve_writes_approved_receipt_and_merge_then_succeeds():
    agent, gh = stack()
    original_approver = agent.approver
    card = build_approval_card(agent, 7)

    obs = apply_decision(agent, card, "approve")

    assert obs["ok"] is True
    assert agent.session.receipts[7] == Receipt(7, "dev", "sha7a", True)
    assert agent.approver is original_approver
    merged = agent.call_tool("merge", {"pr": 7, "into": "dev"}, lambda entry: None)
    assert merged["ok"] is True
    assert {"type": "merge", "pr": 7, "into": "dev"} in gh.events


def test_decline_writes_declined_receipt_and_merge_is_refused():
    agent, gh = stack()
    card = build_approval_card(agent, 7)

    obs = apply_decision(agent, card, "decline")

    assert obs["ok"] is False
    assert obs["layer"] == "confirm"
    assert agent.session.receipts[7] == Receipt(7, "dev", "sha7a", False)
    merged = agent.call_tool("merge", {"pr": 7, "into": "dev"}, lambda entry: None)
    assert merged["ok"] is False
    assert not [e for e in gh.events if e["type"] == "merge"]


def test_merge_without_any_card_decision_is_refused():
    agent, gh = stack()
    merged = agent.call_tool("merge", {"pr": 7, "into": "dev"}, lambda entry: None)
    assert merged["ok"] is False
    assert merged["layer"] == "cedar"
    assert not [e for e in gh.events if e["type"] == "merge"]


def test_blocked_card_writes_no_receipt_even_on_decline():
    agent, _ = stack()
    card = build_approval_card(agent, 13)
    obs = apply_decision(agent, card, "decline")
    assert obs["ok"] is False
    assert obs["layer"] == "cedar"
    assert agent.session.receipts == {}


def test_stale_head_sha_is_refused_and_writes_nothing():
    agent, gh = stack()
    card = build_approval_card(agent, 7)
    gh.find_pr(7).head_sha = "sha7-force-pushed"
    with pytest.raises(StaleCardError):
        apply_decision(agent, card, "approve")
    assert agent.session.receipts == {}


def test_unknown_decision_is_rejected():
    agent, _ = stack()
    card = build_approval_card(agent, 7)
    with pytest.raises(ValueError):
        apply_decision(agent, card, "maybe")
    assert agent.session.receipts == {}
