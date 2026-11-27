"""Approval card for the in-process confirm_merge gate (local stub, not wired to AgentCore).

The card is the payload an AgentCore `inline_function` approval card would render. The shape
here is a local stand-in. It is not checked against the live service.

The card reads server state through Interceptor.enrich, the same function the agent uses. Its
blockers come from the Cedar policy engine, so the card never copies the forbid rules. The
card makes no HTTP call and no AWS call.

apply_decision records the human's answer by calling tools.confirm_merge through Agent.call_tool.
Every layer runs on that call, and confirm_merge writes the Receipt into SessionState.receipts.
Approve writes an approved receipt. Decline writes a receipt with approved=False. Merge still needs
an approved receipt for the same PR, target and head SHA (tools.merge checks ctx["human_confirmed"]).
A card blocked by Cedar, for example on CI or an injection flag, writes no receipt, because the gate
has already refused the merge.
"""

from __future__ import annotations

from typing import Any

from .agent import Agent

CARD_KIND = "inline_function"
CARD_TOOL = "confirm_merge"
DECISIONS = ("approve", "decline")


class StaleCardError(Exception):
    """The PR head changed after the card was built. Build a new card before deciding."""


def build_approval_card(agent: Agent, pr_number: int, into: str | None = None) -> dict[str, Any]:
    """Build the confirm_merge card for one PR. `into` defaults to the PR's base branch."""
    pr = agent.gh.find_pr(pr_number)
    target = into if into is not None else (pr.base if pr is not None else None)
    raw: dict[str, Any] = {"pr": pr_number}
    if target is not None:
        raw["into"] = target
    args, ctx, _ = agent.interceptor.enrich(CARD_TOOL, raw, agent.session)

    blockers: list[str] = []
    if pr is None:
        blockers.append(f"PR #{pr_number} not found")
    else:
        if args.get("into") != pr.base:
            blockers.append(f"into {args.get('into')!r} is not the PR base {pr.base!r}")
        policy = agent.policy.authorize(CARD_TOOL, ctx)
        if not policy.allowed:
            blockers.append(policy.reason)

    fields: dict[str, Any] = {
        "pr": pr_number,
        "prTitle": pr.title if pr is not None else None,
        "into": args.get("into"),
        "base": pr.base if pr is not None else None,
        "ci": ctx.get("ci"),
        "approvals": ctx.get("approvals"),
        "diffLines": ctx.get("diff_lines"),
        "hasProtectedPath": bool(ctx.get("has_protected_path", False)),
        "headSha": pr.head_sha if pr is not None else None,
        "injectionFlagged": bool(ctx.get("injection_flagged", False)),
    }
    return {
        "kind": CARD_KIND,
        "tool": CARD_TOOL,
        "title": f"Confirm merge of PR #{pr_number}",
        "summary": _summary(fields),
        "fields": fields,
        "actions": [
            {"id": "approve", "label": "Approve", "enabled": not blockers, "blockedBy": blockers},
            {"id": "decline", "label": "Decline", "enabled": True, "blockedBy": []},
        ],
    }


def _summary(f: dict[str, Any]) -> str:
    if f["prTitle"] is None:
        return f"PR #{f['pr']} is not on the repo. Nothing can be merged."
    return (
        f"Merge PR #{f['pr']} ({f['prTitle']}) into {f['into']}. "
        f"CI {f['ci']}, {f['approvals']} approval(s), {f['diffLines']} diff lines. "
        f"Protected paths: {'yes' if f['hasProtectedPath'] else 'no'}. "
        f"Prompt-injection flag: {'yes' if f['injectionFlagged'] else 'no'}."
    )


def apply_decision(agent: Agent, card: dict[str, Any], decision: str) -> dict[str, Any]:
    """Record the human's Approve or Decline for a card. Returns the tool observation.

    The one-shot approver answers the confirm_merge call with the decision. The agent's own
    approver is restored afterwards. Refuses if the PR is gone or its head SHA moved.
    """
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {DECISIONS}, got {decision!r}")
    fields = card["fields"]
    pr_number = fields["pr"]
    pr = agent.gh.find_pr(pr_number)
    if pr is None or pr.head_sha != fields["headSha"]:
        raise StaleCardError(f"PR #{pr_number} changed or disappeared since the card was built")

    answer = decision == "approve"
    previous = agent.approver
    agent.approver = lambda summary: answer
    try:
        return agent.call_tool(CARD_TOOL, {"pr": pr_number, "into": fields["into"]}, agent.session.audit.append)
    finally:
        agent.approver = previous
