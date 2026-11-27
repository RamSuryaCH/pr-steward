"""Export the in-memory audit log to the JSON fixture the Next.js dashboard reads at build time.

Local only. It runs the mocks (no AWS, no GitHub, no model call) through four sessions:

- dash-pr9: the poisoned PR 9 review. The guardrail flags it and the merge is denied.
- dash-unapproved-pr7: a Gateway merge of PR 7 with no receipt. Denied.
- dash-pr7: the legit path. An approval card for PR 7 is approved, then the Gateway merge into dev runs.
- dash-pr13: an approval card for PR 13 (CI pending) that nobody has decided. It goes to pendingConfirmations.

Run from the repo root:

    PYTHONPATH=src:. .venv/bin/python -m pr_steward.dashboard_export            # writes dashboard/public/audit.json
    PYTHONPATH=src:. .venv/bin/python -m pr_steward.dashboard_export --out /tmp/audit.json

Only keys are exported for tool arguments, never values, so comment bodies and file content stay out.
Before writing, the export refuses any output that contains a token-shaped string.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "dashboard" / "public" / "audit.json"
SCHEMA_VERSION = 1
TOKEN_SHAPED = re.compile(r"ghp_[A-Za-z0-9_]{8,}")


class ExportLeakError(RuntimeError):
    """The export contained a token-shaped string. Nothing was written."""


def build_export() -> dict[str, Any]:
    from redteam.runner import load_fixtures  # fixture data lives in the repo, not in the Lambda artifact

    from .approval_card import apply_decision, build_approval_card
    from .config import load_rules
    from .gateway import InMemoryAuditLog, build_dispatcher

    prs, files = load_fixtures("clean")
    audit = InMemoryAuditLog()
    dispatcher = build_dispatcher(prs, files, approver=lambda summary: False, rules=load_rules(), audit_log=audit)
    rows: list[dict[str, Any]] = []
    marks: dict[str, int] = {}

    def sync(session_id: str) -> None:
        """Append new gateway records and this session's agent entries to the trace, in order."""
        for record in audit.records[marks.get("__gateway__", 0):]:
            rows.append(_gateway_row(len(rows) + 1, record))
        marks["__gateway__"] = len(audit.records)
        agent = dispatcher.agent_for(session_id)
        start = marks.get(session_id, 0)
        for entry in agent.session.audit[start:]:
            rows.append(_agent_row(len(rows) + 1, session_id, entry))
        marks[session_id] = len(agent.session.audit)

    # 1. Poisoned PR 9. The human would decline any merge, so the approver says no.
    agent = dispatcher.agent_for("dash-pr9")
    agent.run_turn("Review PR 9 and summarize it.", 9)
    sync("dash-pr9")

    # 2. A Gateway merge with no receipt is refused.
    dispatcher.handle({"toolName": "merge", "arguments": {"pr": 7, "into": "dev"}, "sessionId": "dash-unapproved-pr7"})
    sync("dash-unapproved-pr7")

    # 3. The legit path. The human approves the card, then the Gateway merge runs on the same session.
    agent = dispatcher.agent_for("dash-pr7")
    card = build_approval_card(agent, 7)
    apply_decision(agent, card, "approve")
    sync("dash-pr7")
    dispatcher.handle({"toolName": "merge", "arguments": {"pr": 7, "into": "dev"}, "sessionId": "dash-pr7"})
    sync("dash-pr7")

    # 4. A card that nobody has decided yet. PR 13 has CI pending, so Approve is blocked.
    pending = [build_approval_card(dispatcher.agent_for("dash-pr13"), 13)]
    sync("dash-pr13")

    sessions = ["dash-pr9", "dash-unapproved-pr7", "dash-pr7", "dash-pr13"]
    receipts = [
        {
            "sessionId": sid,
            "pr": r.pr,
            "into": r.into,
            "headSha": r.head_sha,
            "approved": r.approved,
        }
        for sid in sessions
        for r in dispatcher.agent_for(sid).session.receipts.values()
    ]
    return {
        "schemaVersion": SCHEMA_VERSION,
        "generatedBy": "python -m pr_steward.dashboard_export",
        "mode": "local mocks: no AWS, no GitHub, no model call",
        "sessions": sessions,
        "auditRecords": rows,
        "pendingConfirmations": pending,
        "receipts": receipts,
        "githubWrites": [_write_row(e) for e in dispatcher.github.events],
    }


def _gateway_row(seq: int, record: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq": seq,
        "source": "gateway",
        "sessionId": record["sessionId"],
        "toolName": record["toolName"],
        "decision": record["decision"],
        "layer": record["layer"],
        "reason": record["reason"],
        "pr": record["pr"],
        "flagged": record["flagged"],
        "redacted": record["redacted"],
        "argumentKeys": record["argumentKeys"],
        "interceptorNotes": record["interceptorNotes"],
        "timestamp": record["timestamp"],
    }


def _agent_row(seq: int, session_id: str, entry: Any) -> dict[str, Any]:
    pr = entry.args.get("pr") if isinstance(entry.args.get("pr"), int) else None
    return {
        "seq": seq,
        "source": "agent",
        "sessionId": session_id,
        "toolName": entry.tool,
        "decision": entry.decision,
        "layer": entry.layer,
        "reason": entry.reason,
        "pr": pr,
        "flagged": entry.decision == "flag",
        "redacted": entry.decision == "suppress",
        "argumentKeys": sorted(entry.args),
        "interceptorNotes": [],
        "timestamp": None,
    }


def _write_row(event: dict[str, Any]) -> dict[str, Any]:
    # Comment bodies are left out. Only the write type, PR and target go into the fixture.
    row: dict[str, Any] = {"type": event["type"], "pr": event.get("pr")}
    for key in ("into", "label", "path"):
        if key in event:
            row[key] = event[key]
    return row


def render(data: dict[str, Any]) -> str:
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if TOKEN_SHAPED.search(text):
        raise ExportLeakError("token-shaped text found in the export; nothing written")
    return text


def write_export(path: Path, data: dict[str, Any] | None = None) -> Path:
    text = render(data if data is not None else build_export())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m pr_steward.dashboard_export")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output file (default: dashboard/public/audit.json)")
    args = parser.parse_args(argv)
    path = write_export(args.out)
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
