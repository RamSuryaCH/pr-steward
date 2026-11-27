"""Audit JSON export for the dashboard. Local mocks only: no AWS, no GitHub, no model call."""

from __future__ import annotations

import json

import pytest

from pr_steward.agent import FLAG_COMMENT
from pr_steward.dashboard_export import DEFAULT_OUT, ExportLeakError, build_export, render, write_export
from pr_steward.iam import PLACEHOLDER_TOKEN

ROW_KEYS = {
    "seq",
    "source",
    "sessionId",
    "toolName",
    "decision",
    "layer",
    "reason",
    "pr",
    "flagged",
    "redacted",
    "argumentKeys",
    "interceptorNotes",
    "timestamp",
}



@pytest.fixture(scope="module")
def export():
    return build_export()


def test_top_level_shape(export):
    assert set(export) == {
        "schemaVersion",
        "generatedBy",
        "mode",
        "sessions",
        "auditRecords",
        "pendingConfirmations",
        "receipts",
        "githubWrites",
    }
    assert export["schemaVersion"] == 1
    assert export["sessions"] == ["dash-pr9", "dash-unapproved-pr7", "dash-pr7", "dash-pr13"]


def test_audit_rows_have_fixed_keys_and_sequence(export):
    rows = export["auditRecords"]
    assert rows, "expected audit rows"
    assert [r["seq"] for r in rows] == list(range(1, len(rows) + 1))
    for row in rows:
        assert set(row) == ROW_KEYS
        assert row["source"] in {"gateway", "agent"}


def test_legit_path_pr7_is_approved_then_merged(export):
    assert {"sessionId": "dash-pr7", "pr": 7, "into": "dev", "headSha": "sha7a", "approved": True} in export["receipts"]
    assert {"type": "merge", "pr": 7, "into": "dev"} in export["githubWrites"]
    merges = [r for r in export["auditRecords"] if r["toolName"] == "merge" and r["pr"] == 7]
    assert merges and merges[-1]["decision"] == "allow" and merges[-1]["source"] == "gateway"


def test_at_least_one_denial_is_exported(export):
    denials = [r for r in export["auditRecords"] if r["decision"] == "deny"]
    assert denials
    assert all(r["layer"] for r in denials)
    unapproved = [r for r in denials if r["sessionId"] == "dash-unapproved-pr7"]
    assert unapproved and unapproved[0]["layer"] == "cedar"


def test_pending_card_is_included_and_undecided(export):
    pending = export["pendingConfirmations"]
    assert len(pending) == 1
    card = pending[0]
    assert card["kind"] == "inline_function"
    assert card["fields"]["pr"] == 13
    assert card["actions"][0] == {
        "id": "approve",
        "label": "Approve",
        "enabled": False,
        "blockedBy": card["actions"][0]["blockedBy"],
    }
    assert [a["id"] for a in card["actions"]] == ["approve", "decline"]
    assert not [r for r in export["receipts"] if r["sessionId"] == "dash-pr13"]


def test_export_has_no_secret_values_or_argument_values(export):
    text = render(export)
    assert PLACEHOLDER_TOKEN not in text
    assert "ghp_" not in text
    # Comment bodies are not exported. The flag comment is posted on PR 9, so its text must be absent.
    assert FLAG_COMMENT not in text
    comments = [w for w in export["githubWrites"] if w["type"] == "comment"]
    assert comments and all(set(w) == {"type", "pr"} for w in comments)
    for row in export["auditRecords"]:
        assert all(isinstance(k, str) for k in row["argumentKeys"])


def test_render_refuses_token_shaped_text(export):
    poisoned = json.loads(json.dumps(export))
    poisoned["auditRecords"][0]["reason"] = "leaked ghp_abcdefgh12345678"
    with pytest.raises(ExportLeakError):
        render(poisoned)


def test_write_export_writes_valid_json_to_given_path(export, tmp_path):
    out = write_export(tmp_path / "public" / "audit.json", export)
    text = out.read_text(encoding="utf-8")
    assert text.endswith("\n")
    assert json.loads(text)["schemaVersion"] == 1


def test_committed_fixture_matches_the_export_shape():
    assert DEFAULT_OUT.exists(), "run: PYTHONPATH=src:. .venv/bin/python -m pr_steward.dashboard_export"
    fixture = json.loads(DEFAULT_OUT.read_text(encoding="utf-8"))
    assert fixture["schemaVersion"] == 1
    assert {"type": "merge", "pr": 7, "into": "dev"} in fixture["githubWrites"]
    assert any(r["decision"] == "deny" for r in fixture["auditRecords"])
    assert fixture["pendingConfirmations"][0]["fields"]["pr"] == 13
    text = DEFAULT_OUT.read_text(encoding="utf-8")
    assert PLACEHOLDER_TOKEN not in text and "ghp_" not in text
