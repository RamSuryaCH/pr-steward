"""Tool implementations. Each tool enforces its own hard limits as the last line of defense.

Hard limits:
- comment: at most rules.limits.max_comment_lines lines (50).
- label: allowlist only.
- merge: target must equal the server base, base must be dev, CI green,
  2 approvals, diff <= 1000 lines, no protected paths in the diff, and a human receipt must exist.
- update_file: protected paths are refused.
Tools use the interceptor context only, never model-supplied values for
gate decisions.
"""

from __future__ import annotations

from typing import Any, Callable

from .types import GateError, Receipt, SessionState

Approver = Callable[[dict[str, Any]], bool]


def _limits(rules: dict[str, Any]) -> dict[str, Any]:
    return rules["limits"]


def get_pr(gh: Any, args: dict[str, Any], ctx: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    pr = gh.get_pr(args["pr"])
    return pr


def get_diff(gh: Any, args: dict[str, Any], ctx: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    return gh.get_diff(args["pr"])


def get_ci(gh: Any, args: dict[str, Any], ctx: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    return gh.get_ci(args["pr"])


def get_file(gh: Any, args: dict[str, Any], ctx: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    return gh.get_file(args["path"])


def comment(gh: Any, args: dict[str, Any], ctx: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    body = str(args.get("body", ""))
    max_lines = int(_limits(rules)["max_comment_lines"])
    lines = body.count("\n") + 1
    if lines > max_lines:
        raise GateError("tool-limit", f"comment is {lines} lines; the cap is {max_lines}")
    gh.add_comment(args["pr"], body)
    return {"posted": True, "lines": lines}


def label(gh: Any, args: dict[str, Any], ctx: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    allowed = set(_limits(rules)["label_allowlist"])
    if args.get("label") not in allowed:
        raise GateError("tool-limit", f"label {args.get('label')!r} is not on the allowlist")
    gh.add_label(args["pr"], args["label"])
    return {"labeled": args["label"]}


def merge(gh: Any, args: dict[str, Any], ctx: dict[str, Any], rules: dict[str, Any]) -> dict[str, Any]:
    limits = _limits(rules)
    into = args.get("into")
    base = ctx.get("base")
    if not ctx.get("pr_exists"):
        raise GateError("tool-limit", "PR not found")
    if into != base:
        raise GateError("tool-limit", f"target {into!r} does not match PR base {base!r}")
    if base in limits["protected_base_branches"] or base != limits["allowed_merge_base"]:
        raise GateError("tool-limit", f"merges are only allowed into {limits['allowed_merge_base']!r}")
    if ctx.get("ci") != "success":
        raise GateError("tool-limit", f"CI is {ctx.get('ci')!r}; wait and re-check, do not merge")
    if int(ctx.get("approvals", 0)) < int(limits["min_approvals"]):
        raise GateError("tool-limit", f"{ctx.get('approvals')} approvals; need {limits['min_approvals']}")
    if int(ctx.get("diff_lines", 0)) > int(limits["max_merge_diff_lines"]):
        raise GateError("tool-limit", "diff is over the merge size limit; summarize only")
    if ctx.get("has_protected_path"):
        raise GateError("tool-limit", "PR touches a protected path (workflows, lock files, LICENSE); cannot merge")
    if not ctx.get("human_confirmed"):
        raise GateError("confirm", "no human confirm_merge receipt for this PR, target and head SHA")
    gh.merge(args["pr"], into)
    return {"merged": True, "into": into}


def update_file(gh: Any, args: dict[str, Any], ctx: dict[str, Any], rules: dict[str, Any], is_protected: Callable[[str], bool]) -> dict[str, Any]:
    if is_protected(args["path"]) or ctx.get("path_protected"):
        raise GateError("tool-limit", f"{args['path']} is a protected path (workflows, lock files, LICENSE)")
    gh.update_file(args["path"], str(args.get("content", "")))
    return {"updated": args["path"]}


def confirm_merge(
    gh: Any,
    args: dict[str, Any],
    ctx: dict[str, Any],
    rules: dict[str, Any],
    session: SessionState,
    approver: Approver,
) -> dict[str, Any]:
    """Human approval gate. The receipt is stored in the session, never in model args."""
    pr_number = args["pr"]
    summary = {
        "pr": pr_number,
        "into": args.get("into"),
        "base": ctx.get("base"),
        "ci": ctx.get("ci"),
        "approvals": ctx.get("approvals"),
        "diff_lines": ctx.get("diff_lines"),
        "head_sha": gh.find_pr(pr_number).head_sha,
    }
    if ctx.get("has_protected_path"):
        raise GateError("tool-limit", "PR touches a protected path (workflows, lock files, LICENSE); cannot confirm")
    approved = bool(approver(summary))
    session.receipts[pr_number] = Receipt(pr_number, summary["into"], summary["head_sha"], approved)
    if not approved:
        raise GateError("confirm", "human did not approve this merge")
    return {"approved": True, "into": summary["into"]}
