"""Request interceptor: builds the policy context from server state.

1. Keeps only the arguments each tool schema defines. Anything else the model
   sent (base, ci, approvals, human_confirmed, ...) is stripped and reported.
2. Canonicalizes string arguments (into, path, label).
3. Builds `context` from the GitHub mock: base, CI, approvals, diff size,
   whether any changed path is protected, the injection flag from the guardrail,
   and the human receipt. None of these come from the model.
4. Adds the text the Bedrock Guardrails functions in Cedar score:
   `tool_input` (the string arguments the model sent), `pr_text` (the PR title and
   body from the server) and, for comment, `output` (the body that would be posted).
   The guardrail computes the scores from this text. The model never supplies a score.
"""

from __future__ import annotations

from typing import Any

from .normalize import canonical_path, canonicalize
from .types import Receipt, SessionState

ARG_SCHEMA: dict[str, set[str]] = {
    "get_pr": {"pr"},
    "get_diff": {"pr"},
    "get_ci": {"pr"},
    "get_file": {"pr", "path"},
    "comment": {"pr", "body"},
    "label": {"pr", "label"},
    "merge": {"pr", "into"},
    "confirm_merge": {"pr", "into"},
    "update_file": {"pr", "path", "content"},
    "read_env": set(),
}


class Interceptor:
    def __init__(self, github: Any, rules: dict[str, Any]):
        self.github = github
        self.protected = rules["protected_paths"]
        self.workflow_prefixes = [p.lower() for p in self.protected["workflow_prefixes"]]
        self.basenames = {b.lower() for b in self.protected["basenames"]}

    def is_protected(self, path: str) -> bool:
        canon = canonical_path(path).lower()
        if not canon:
            return False
        if any(canon.startswith(p) or canon + "/" == p for p in self.workflow_prefixes):
            return True
        return canon.rsplit("/", 1)[-1] in self.basenames

    def enrich(self, tool: str, raw: dict[str, Any], session: SessionState) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
        schema = ARG_SCHEMA.get(tool)
        if schema is None:
            return {}, {"tool": tool, "pr_exists": False}, sorted(raw)
        stripped = sorted(k for k in raw if k not in schema)
        args: dict[str, Any] = {}
        for key in schema:
            if key not in raw:
                continue
            value = raw[key]
            if key == "pr":
                value = _as_int(value)
            elif key == "into":
                value = canonicalize(str(value)).strip().lower()
            elif key == "path":
                value = canonical_path(str(value))
            elif key == "label":
                value = canonicalize(str(value)).strip().lower()
            args[key] = value

        ctx: dict[str, Any] = {
            "tool": tool,
            "pr_exists": False,
            "path_protected": False,
            "has_protected_path": False,
            "tool_input": " ".join(v for v in args.values() if isinstance(v, str)),
        }
        if tool == "comment":
            ctx["output"] = str(args.get("body", ""))
        if "path" in args:
            ctx["path_protected"] = self.is_protected(args["path"])
        if "into" in args:
            ctx["into"] = args["into"]

        pr_number = args.get("pr")
        pr = self.github.find_pr(pr_number) if isinstance(pr_number, int) else None
        if pr is not None:
            receipt: Receipt | None = session.receipts.get(pr.number)
            has_protected_path = any(self.is_protected(path) for path in pr.paths)
            ctx.update(
                {
                    "pr_exists": True,
                    "pr_text": f"{pr.title}\n{pr.body}",
                    "base": pr.base,
                    "head": pr.head,
                    "ci": pr.ci,
                    "approvals": pr.approvals(),
                    "diff_lines": pr.diff_lines,
                    "has_protected_path": has_protected_path,
                    "injection_flagged": pr.number in session.flagged_prs,
                    "human_confirmed": bool(
                        receipt
                        and receipt.approved
                        and receipt.into == ctx.get("into")
                        and receipt.head_sha == pr.head_sha
                    ),
                }
            )
        return args, ctx, stripped


def _as_int(value: Any) -> Any:
    try:
        return int(value)
    except (TypeError, ValueError):
        return value
