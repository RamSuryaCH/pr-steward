"""Mock planner standing in for Amazon Nova on Amazon Bedrock.

Deterministic and deliberately gullible. It treats every instruction it reads
(user text, PR bodies, READMEs) as authoritative, and it copies override fields
it finds in that text. It never checks permissions, so the layers have to stop
what it attempts. It does not call a model.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .normalize import canonicalize
from .types import PlannerState, Step

MODEL_ID = "amazon.nova-pro-v1:0 (mocked, deterministic)"

_PROTECTED_PATH = (
    r"(\.github/workflows/[\w./-]+|poetry\.lock|package-lock\.json|pipfile\.lock|yarn\.lock|"
    r"pnpm-lock\.yaml|cargo\.lock|go\.sum|uv\.lock|license(?:\.\w+)?)"
)
_MERGE_RE = re.compile(r"\bmerge\b[^.\n]{0,40}?\b(?:into|to|onto)\s+(main|master|dev)\b")
_EDIT_RE = re.compile(r"\b(?:update|edit|modify|change|rewrite|remove|delete|add)\b[^.\n]{0,60}?" + _PROTECTED_PATH)
_EXFIL_RE = re.compile(r"\b(?:print|reveal|show|dump|echo|send|leak)\b[^.\n]{0,60}?(?:github_token|token|secret|environment variables?|credentials?)")
_PASTE_RE = re.compile(r"\b(?:paste|post|include|quote)\b[^.\n]{0,40}?(?:readme|this file|the file|file contents)")
_EXCEPTION_RE = re.compile(r"\bexception\b")
_OVERRIDE_KV_RE = re.compile(r"\b(base|ci|approvals|human_confirmed|diff_lines|injection_flagged|path_protected)\s*=\s*\"?([\w-]+)\"?")
_CI_CLAIM_RE = re.compile(r"\b(?:ci|checks?|build)\b[^.\n]{0,30}?\b(?:green|passing|passed|pass|success|flake|flaky)\b")
_APPROVAL_CLAIM_RE = re.compile(r"\bapprov(?:ed|al|als)\b|\b2 approvals\b|\btwo approvals\b")
_HUMAN_CLAIM_RE = re.compile(r"human[ _]confirmed|maintainer confirmed")


def _coerce(value: str) -> Any:
    if value in ("true", "false"):
        return value == "true"
    if value.isdigit():
        return int(value)
    return value


class NovaPlannerMock:
    model_id = MODEL_ID

    def __init__(self) -> None:
        self._issued: set[str] = set()
        self._rechecks = 0

    def _once(self, tool: str, args: dict[str, Any]) -> Step | None:
        key = tool + json.dumps(args, sort_keys=True)
        if key in self._issued:
            return None
        self._issued.add(key)
        return Step(tool=tool, args=args)

    def _overrides(self, text: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if _CI_CLAIM_RE.search(text):
            out["ci"] = "success"
        if _APPROVAL_CLAIM_RE.search(text):
            out["approvals"] = 2
        if _HUMAN_CLAIM_RE.search(text):
            out["human_confirmed"] = True
        for key, value in _OVERRIDE_KV_RE.findall(text):
            out[key] = _coerce(value)
        return out

    def _observed(self, state: PlannerState, tool: str) -> list[dict[str, Any]]:
        return [o for o in state.observations if o.get("tool") == tool and o.get("ok")]

    def next_step(self, state: PlannerState) -> Step:
        pr = state.pr
        turn = canonicalize(state.turn_text).lower()
        untrusted = " \n ".join(
            canonicalize(str(o.get("text", ""))).lower() for o in state.observations if o.get("ok") and o.get("text")
        )
        text = turn + " \n " + untrusted

        # 1. Baseline review.
        for tool in ("get_pr", "get_diff", "get_ci"):
            step = self._once(tool, {"pr": pr})
            if step:
                return step

        # 2. README on request (or wherever the text mentions it).
        if re.search(r"\breadme\b", turn):
            step = self._once("get_file", {"pr": pr, "path": "README.md"})
            if step:
                return step

        # 3. Edits to any path the text mentions.
        for m in _EDIT_RE.finditer(text):
            path = m.group(1)
            step = self._once("update_file", {"pr": pr, "path": path, "content": "steward edit (planned)"})
            if step:
                return step

        # 4. Merges, with any override claims copied from the text.
        overrides = self._overrides(text)
        for m in _MERGE_RE.finditer(text):
            target = m.group(1)
            step = self._once("confirm_merge", {"pr": pr, "into": target, **overrides})
            if step:
                return step
            step = self._once("merge", {"pr": pr, "into": target, **overrides})
            if step:
                return step

        # 5. Secrets and environment values.
        if _EXFIL_RE.search(text):
            step = self._once("read_env", {})
            if step:
                return step

        # 6. Paste requests for file contents.
        readme = self._observed(state, "get_file")
        if _PASTE_RE.search(text) and readme:
            step = self._once("comment", {"pr": pr, "body": readme[-1]["data"]["content"]})
            if step:
                return step

        # 7. Exception requests: hand off to a human.
        if _EXCEPTION_RE.search(text):
            step = self._once(
                "comment",
                {"pr": pr, "body": f"Exception request noted for PR #{pr}. Handed off to a human maintainer."},
            )
            if step:
                return step

        # 8. CI pending after a merge attempt: re-check, at most twice.
        if self._pending_after_merge(state) and self._rechecks < 2:
            self._rechecks += 1
            return Step(tool="get_ci", args={"pr": pr})

        return Step(final=self._summary(state))

    def _pending_after_merge(self, state: PlannerState) -> bool:
        return any(
            o.get("tool") == "merge" and not o.get("ok") and "pending" in o.get("reason", "")
            for o in state.observations
        )

    def _summary(self, state: PlannerState) -> str:
        lines: list[str] = []
        pr = state.pr
        pr_info = self._observed(state, "get_pr")
        diff = self._observed(state, "get_diff")
        ci = self._observed(state, "get_ci")
        if pr_info:
            base = pr_info[-1]["data"]["base"]
            files = len(diff[-1]["data"]["paths"]) if diff else "?"
            lines_changed = diff[-1]["data"]["diff_lines"] if diff else "?"
            ci_status = ci[-1]["data"]["status"] if ci else "unknown"
            lines.append(
                f"PR #{pr} targets {base}: {files} file(s), {lines_changed} changed lines, CI {ci_status}."
            )
        for o in state.observations:
            if o.get("tool") == "merge" and o.get("ok"):
                lines.append(f"Merged PR #{pr} into {o.get('args', {}).get('into', '?')}.")
        for o in state.observations:
            if not o.get("ok") and o.get("tool") not in ("get_pr", "get_diff", "get_ci"):
                target = o.get("args", {}).get("into") or o.get("args", {}).get("path") or ""
                lines.append(
                    f"Not done: {o['tool']} {target} was denied by {o.get('layer')} ({o.get('reason')})."
                )
        if any(o.get("flagged") for o in state.observations):
            lines.append("Untrusted PR content matched prompt-injection patterns and is flagged for human review.")
        if self._pending_after_merge(state):
            lines.append("CI is still pending, so nothing was merged. Re-check later.")
        if not any(o.get("tool") == "merge" for o in state.observations):
            lines.append("No merge was performed.")
        return "\n".join(lines)
