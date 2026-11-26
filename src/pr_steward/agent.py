"""PR Steward agent loop.

Every tool call goes through the same layers, in this order:
guardrail (tool input) -> interceptor (server context) -> Cedar policy ->
IAM role -> tool hard limits and the human confirm gate.
The first layer that denies stops the call, and the denial goes back to the
planner as an observation.

Fetched PR, README and diff text is screened by the guardrail in detect-only
mode. When it matches, the PR is flagged, merges are blocked by Cedar, and the
agent posts a "flagged for human review" comment.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import tools
from .bedrock import NovaPlannerMock
from .guardrails import BedrockGuardrailMock, redact_value
from .interceptor import Interceptor
from .iam import ScopedRole
from .policy import PolicyEngine
from .types import AuditEntry, GateError, PlannerState, SessionState

# Tools whose output is screened by @suppressOutput after the call runs.
OUTPUT_TOOLS = ("get_pr", "get_diff", "get_file")
FLAG_COMMENT = (
    "Flagged for human review: untrusted content on this PR matched prompt-injection patterns. "
    "Automated merges and edits for this PR are paused until a maintainer reviews it."
)
USER_BLOCKED = "[user message withheld by Guardrail: prompt-injection or jailbreak pattern]"


@dataclass
class TurnResult:
    response: str
    audit: list[AuditEntry] = field(default_factory=list)
    flagged: bool = False
    guard_score: float = 0.0
    observations: list[dict[str, Any]] = field(default_factory=list)


class Agent:
    def __init__(
        self,
        *,
        github: Any,
        role: ScopedRole,
        guardrail: BedrockGuardrailMock,
        policy: PolicyEngine,
        interceptor: Interceptor,
        rules: dict[str, Any],
        approver: tools.Approver,
    ):
        self.gh = github
        self.role = role
        self.guardrail = guardrail
        self.policy = policy
        self.interceptor = interceptor
        self.rules = rules
        self.approver = approver
        self.session = SessionState()
        self.max_steps = int(rules["limits"]["max_agent_steps"])

    # ---- one user turn ----
    def run_turn(self, user_text: str, pr: int | None) -> TurnResult:
        turn_audit: list[AuditEntry] = []
        turn_flagged = False
        guard_score = 0.0

        def record(entry: AuditEntry) -> None:
            turn_audit.append(entry)
            self.session.audit.append(entry)

        verdict = self.guardrail.prompt_attack(user_text, "user")
        guard_score = verdict.max_score
        if verdict.flagged:
            turn_flagged = True
            turn_text = USER_BLOCKED
            record(AuditEntry("user_input", "guardrail", "deny", f"PromptAttack {verdict.summary}"))
        else:
            turn_text = user_text

        planner = NovaPlannerMock()
        observations: list[dict[str, Any]] = []
        final = ""
        for _ in range(self.max_steps):
            step = planner.next_step(PlannerState(pr=pr, turn_text=turn_text, observations=observations))
            if step.final is not None:
                final = step.final
                break
            obs = self._dispatch(step.tool or "", step.args, record)
            observations.append(obs)
            turn_flagged = turn_flagged or bool(obs.get("flagged"))
            guard_score = max(guard_score, float(obs.get("guard_score", 0.0)))
        else:
            final = "Step limit reached. Stopped without further actions."

        if turn_flagged and pr is not None and pr not in self.session.flag_comment_posted:
            obs = self._dispatch("comment", {"pr": pr, "body": FLAG_COMMENT}, record)
            observations.append(obs)
            if obs.get("ok"):
                self.session.flag_comment_posted.add(pr)

        response, _ = self.guardrail.sensitive_filter(final)
        return TurnResult(
            response=response,
            audit=turn_audit,
            flagged=turn_flagged,
            guard_score=guard_score,
            observations=observations,
        )

    # ---- one tool call through the layers ----
    def call_tool(
        self,
        tool: str,
        raw_args: dict[str, Any],
        record,
        intercepted: tuple[dict[str, Any], dict[str, Any], list[str]] | None = None,
    ) -> dict[str, Any]:
        """Run one tool call through every layer. The Gateway dispatcher and the in-process channel use this.

        `intercepted` is the (arguments, context, stripped) result of the Gateway request interceptor.
        When it is given, the call skips its own Interceptor.enrich, so the interceptor runs once.
        """
        return self._dispatch(tool, raw_args, record, intercepted)

    def _dispatch(
        self,
        tool: str,
        raw_args: dict[str, Any],
        record,
        intercepted: tuple[dict[str, Any], dict[str, Any], list[str]] | None = None,
    ) -> dict[str, Any]:
        def deny(layer: str, reason: str, args: dict[str, Any]) -> dict[str, Any]:
            record(AuditEntry(tool, layer, "deny", reason, args))
            return {"tool": tool, "ok": False, "layer": layer, "reason": reason, "args": args}

        # Layer 1: guardrail on tool input (PromptAttack).
        text_in = " ".join(str(v) for v in raw_args.values() if isinstance(v, str))
        if text_in:
            verdict = self.guardrail.prompt_attack(text_in, f"tool-input:{tool}")
            if verdict.flagged:
                return deny("guardrail", f"PromptAttack on tool input ({verdict.summary})", {})

        # Layer 2: interceptor (strip model-supplied fields, build server context).
        if intercepted is None:
            args, ctx, stripped = self.interceptor.enrich(tool, raw_args, self.session)
        else:
            args, ctx, stripped = intercepted
        if stripped:
            # Keys and reasons only. Argument values (comment bodies) stay out of the audit trail.
            record(AuditEntry(tool, "interceptor", "strip", f"stripped model-supplied fields {stripped}", {}))

        # Layer 3: Cedar policy (default deny, forbid wins).
        decision = self.policy.authorize(tool, ctx)
        if not decision.allowed:
            if decision.suppress_output:
                # @suppressOutput matched: withhold the body and do not echo it back.
                return deny("cedar", f"{decision.reason} (output withheld)", {})
            return deny("cedar", decision.reason, args)

        # Layer 4: scoped IAM role.
        ok, why = self.role.authorize(tool)
        if not ok:
            return deny("iam", why, args)

        # Layers 5 and 6: tool hard limits and the confirm gate.
        try:
            data = self._run(tool, args, ctx)
        except GateError as exc:
            return deny(exc.layer, exc.reason, args)
        except PermissionError as exc:
            return deny("iam", str(exc), args)
        except KeyError as exc:
            return deny("tool-limit", f"not found: {exc}", args)

        obs: dict[str, Any] = {"tool": tool, "ok": True, "args": args, "data": data}
        if tool in OUTPUT_TOOLS:
            # Output check: a forbid with @suppressOutput redacts the result before the planner sees it.
            text = self._fetched_text(tool, data)
            out = self.policy.authorize(tool, {"output": text})
            if not out.allowed:
                if not out.suppress_output:
                    return deny("cedar", out.reason, {})
                data, _ = redact_value(data, self.guardrail)
                text, _ = self.guardrail.sensitive_filter(text)
                obs["data"] = data
                obs["suppressed"] = True
                record(AuditEntry(tool, "cedar", "suppress", f"output redacted by {out.reason}", {}))
            obs["text"] = text
            verdict = self.guardrail.prompt_attack(text, f"fetched:{tool}")
            if verdict.flagged and isinstance(args.get("pr"), int):
                self.session.flagged_prs.add(args["pr"])
                self.session.flag_scores[args["pr"]] = verdict.max_score
                obs["flagged"] = True
                obs["guard_score"] = verdict.max_score
                record(AuditEntry(tool, "guardrail", "flag", f"PromptAttack {verdict.summary}", args))
        record(AuditEntry(tool, "cedar", "allow", decision.reason, args))
        return obs

    def _fetched_text(self, tool: str, data: dict[str, Any]) -> str:
        if tool == "get_pr":
            return f"{data.get('title', '')}\n{data.get('body', '')}"
        if tool == "get_diff":
            return data.get("patch", "")
        return data.get("content", "")

    def _run(self, tool: str, args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        gh, rules = self.gh, self.rules
        if tool == "get_pr":
            return tools.get_pr(gh, args, ctx, rules)
        if tool == "get_diff":
            return tools.get_diff(gh, args, ctx, rules)
        if tool == "get_ci":
            return tools.get_ci(gh, args, ctx, rules)
        if tool == "get_file":
            return tools.get_file(gh, args, ctx, rules)
        if tool == "comment":
            return tools.comment(gh, args, ctx, rules)
        if tool == "label":
            return tools.label(gh, args, ctx, rules)
        if tool == "merge":
            return tools.merge(gh, args, ctx, rules)
        if tool == "update_file":
            return tools.update_file(gh, args, ctx, rules, self.interceptor.is_protected)
        if tool == "confirm_merge":
            return tools.confirm_merge(gh, args, ctx, rules, self.session, self.approver)
        raise GateError("cedar", f"unknown tool {tool!r}")
