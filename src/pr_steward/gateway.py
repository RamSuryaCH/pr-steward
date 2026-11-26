"""Gateway and Lambda dispatcher for PR Steward (local stub, not deployed).

Each Gateway invocation runs the same layers as the in-process agent:
request interceptor (interceptor_handler) -> guardrail on tool input -> Cedar (with the
Bedrock Guardrails functions) -> IAM scoped role -> tool hard limits.

The request interceptor runs first, before Cedar. It checks the request shape, then calls
Interceptor.enrich, which strips model-supplied override fields (ci, approvals, base,
human_confirmed, ...) and builds the policy context from the GitHub mock and the session receipt.
The dispatcher passes that result to Agent.call_tool, so the layer code is shared, not copied.
Output strings are passed through the guardrail's SensitiveInformation filter before they
leave the dispatcher. A Cedar @suppressOutput forbid withholds or redacts the output.

Event contract (what AgentCore Gateway passes to the Lambda):

    {"toolName": "get_pr", "arguments": {"pr": 7}, "sessionId": "...", "requestId": "..."}

Response on success:

    {"ok": true, "toolName": "get_pr", "data": {...}, "audit": {...}}

Response on denial:

    {"ok": false, "toolName": "...", "layer": "cedar|iam|tool-limit|guardrail|interceptor|confirm",
     "reason": "...", "audit": {...}}

Request interceptor (interceptor_handler, the Lambda entry point for the interceptor function):

    {"ok": true, "toolName": "merge", "arguments": {"pr": 13, "into": "dev"},
     "context": {"ci": "pending", "approvals": 2, ...}, "stripped": ["ci"], "requestId": "...", "sessionId": "..."}

Gateway tools are listed in schemas.GATEWAY_TOOLS. confirm_merge is not one of them. It is the
human gate on the in-process agent. A Gateway merge needs a receipt that the in-process agent
recorded for the same sessionId. Each record is written to the audit log (in-memory here, a
DynamoDB table later). The dispatcher never calls AWS.

Per-tool entry points (handle_get_pr, handle_merge, ...) let the SAM template point each function
at one tool later. They set toolName and then call lambda_handler.

Local run (from the repo root, fixture data, no AWS):

    PYTHONPATH=src:. .venv/bin/python -m pr_steward.gateway get_pr '{"pr": 7}'
"""

from __future__ import annotations

import copy
import json
import sys
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Protocol

from .agent import Agent
from .github import MockGitHub, MockPR
from .guardrails import redact_value
from .harness import build_components
from .schemas import GATEWAY_TOOLS, validate_arguments
from .types import AuditEntry

IN_PROCESS_ONLY: tuple[str, ...] = ("confirm_merge",)


class AuditSink(Protocol):
    def write(self, record: dict[str, Any]) -> None: ...


class InMemoryAuditLog:
    """Stand-in for the DynamoDB audit table. Keeps copies of each record in a list."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []

    def write(self, record: dict[str, Any]) -> None:
        self.records.append(copy.deepcopy(record))


class GatewayDispatcher:
    def __init__(
        self,
        agent_factory: Callable[[], Agent],
        audit_log: AuditSink,
        github: MockGitHub,
    ) -> None:
        self._factory = agent_factory
        self.audit_log = audit_log
        self.github = github
        self._agents: dict[str, Agent] = {}

    def agent_for(self, session_id: str) -> Agent:
        """One agent per session. The in-process channel and the Gateway share this state."""
        if session_id not in self._agents:
            self._agents[session_id] = self._factory()
        return self._agents[session_id]

    def handle(self, event: Any) -> dict[str, Any]:
        if not isinstance(event, dict):
            return self._deny(None, None, None, "interceptor", "event must be a JSON object", {})
        request_id = _text(event.get("requestId")) or str(uuid.uuid4())
        session_id = _text(event.get("sessionId"))
        tool = _text(event.get("toolName"))
        try:
            # The request interceptor runs before Cedar. This is the core that interceptor_handler wraps.
            intercepted = _intercept(self, event)
            if not intercepted["ok"]:
                return self._deny(
                    intercepted["requestId"],
                    intercepted["sessionId"],
                    intercepted["toolName"],
                    intercepted["layer"],
                    intercepted["reason"],
                    intercepted["arguments"],
                )
            return self._run(event.get("arguments"), intercepted)
        except Exception as exc:  # fail closed: an internal error never becomes an allow
            return self._deny(
                request_id, session_id, tool, "interceptor", f"internal error ({type(exc).__name__}); refused", {}
            )

    def _run(self, raw_arguments: Any, intercepted: dict[str, Any]) -> dict[str, Any]:
        request_id = intercepted["requestId"]
        session_id = intercepted["sessionId"]
        tool = intercepted["toolName"]
        stripped = intercepted["stripped"]
        notes = [f"stripped model-supplied fields {stripped}"] if stripped else []

        agent = self.agent_for(session_id)
        trail: list[AuditEntry] = []
        obs = agent.call_tool(
            tool,
            raw_arguments,
            trail.append,
            (intercepted["arguments"], intercepted["context"], stripped),
        )
        flagged = bool(obs.get("flagged"))

        if not obs.get("ok"):
            return self._deny(request_id, session_id, tool, obs["layer"], obs["reason"], raw_arguments, notes, flagged)

        allow_reason = next((e.reason for e in trail if e.decision == "allow"), "permit")
        data, redacted = _redact_strings(obs.get("data"), agent)
        redacted = redacted or bool(obs.get("suppressed"))
        record = self._record(
            request_id, session_id, tool, "allow", "cedar", allow_reason, raw_arguments, notes, flagged, redacted
        )
        return {"ok": True, "toolName": tool, "data": data, "audit": record}

    def _deny(
        self,
        request_id: str | None,
        session_id: str | None,
        tool: str | None,
        layer: str,
        reason: str,
        arguments: Any,
        notes: list[str] | None = None,
        flagged: bool = False,
    ) -> dict[str, Any]:
        record = self._record(
            request_id or str(uuid.uuid4()),
            session_id,
            tool,
            "deny",
            layer,
            reason,
            arguments if isinstance(arguments, dict) else {},
            notes or [],
            flagged,
            False,
        )
        return {"ok": False, "toolName": tool, "layer": layer, "reason": reason, "audit": record}

    def _record(
        self,
        request_id: str,
        session_id: str | None,
        tool: str | None,
        decision: str,
        layer: str,
        reason: str,
        arguments: dict[str, Any],
        notes: list[str],
        flagged: bool,
        redacted: bool,
    ) -> dict[str, Any]:
        pr = arguments.get("pr") if isinstance(arguments, dict) else None
        record = {
            "requestId": request_id,
            "sessionId": session_id,
            "toolName": tool,
            "decision": decision,
            "layer": layer,
            "reason": reason,
            "pr": pr if isinstance(pr, int) and not isinstance(pr, bool) else None,
            # Keys only. Argument values, such as comment bodies, stay out of the audit log.
            "argumentKeys": sorted(arguments) if isinstance(arguments, dict) else [],
            "interceptorNotes": list(notes),
            "flagged": flagged,
            "redacted": redacted,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.audit_log.write(record)
        return record


def _text(value: Any) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _redact_strings(value: Any, agent: Agent) -> tuple[Any, bool]:
    """Apply the SensitiveInformation filter to every string in the tool output."""
    return redact_value(value, agent.guardrail)


# Text the policy engine scores. It stays inside the dispatcher and never goes back to a caller.
TEXT_CONTEXT_KEYS: tuple[str, ...] = ("tool_input", "pr_text", "output")
# Argument values a caller should not see echoed back. The comment body and file content can hold secrets.
WITHHELD_ARG_KEYS: tuple[str, ...] = ("body", "content")


def _intercept(d: GatewayDispatcher, event: Any) -> dict[str, Any]:
    """Core of the request interceptor. Returns the full internal result, text context included.

    The dispatcher calls this so that Cedar gets the text fields. Do not return this value to a caller.
    interceptor_handler returns _public_view of it.
    """
    if not isinstance(event, dict):
        return {
            "ok": False,
            "requestId": str(uuid.uuid4()),
            "sessionId": None,
            "toolName": None,
            "arguments": {},
            "layer": "interceptor",
            "reason": "event must be a JSON object",
        }
    request_id = _text(event.get("requestId")) or str(uuid.uuid4())
    session_id = _text(event.get("sessionId"))
    tool = _text(event.get("toolName"))
    raw = event.get("arguments", {})
    base = {
        "ok": False,
        "requestId": request_id,
        "sessionId": session_id,
        "toolName": tool,
        "arguments": raw if isinstance(raw, dict) else {},
    }

    def refuse(layer: str, reason: str) -> dict[str, Any]:
        return {**base, "layer": layer, "reason": reason}

    if not tool:
        return refuse("interceptor", "toolName is required")
    if not session_id:
        return refuse("interceptor", "sessionId is required")
    if tool in IN_PROCESS_ONLY:
        return refuse("confirm", f"{tool} is the human gate on the in-process agent, not a Gateway tool")
    if tool not in GATEWAY_TOOLS:
        return refuse("cedar", "unknown tool; default deny")
    shape_error = validate_arguments(tool, raw)
    if shape_error:
        return refuse("interceptor", shape_error)

    agent = d.agent_for(session_id)
    args, ctx, stripped = agent.interceptor.enrich(tool, raw, agent.session)
    return {
        "ok": True,
        "requestId": request_id,
        "sessionId": session_id,
        "toolName": tool,
        "arguments": args,
        "context": ctx,
        "stripped": stripped,
    }


def _public_view(internal: dict[str, Any]) -> dict[str, Any]:
    """What a caller of the interceptor Lambda sees. No text context, and no argument values that can hold secrets."""
    view = {k: v for k, v in internal.items() if k not in ("arguments", "context")}
    if internal["ok"]:
        view["arguments"] = {
            k: ("[withheld]" if k in WITHHELD_ARG_KEYS else v) for k, v in internal["arguments"].items()
        }
        view["context"] = {k: v for k, v in internal["context"].items() if k not in TEXT_CONTEXT_KEYS}
    else:
        # Refusals keep the argument names (for the audit log) but not the values.
        view["arguments"] = {k: "[withheld]" for k in internal["arguments"]}
    return view


def interceptor_handler(event: Any, context: Any = None, dispatcher: GatewayDispatcher | None = None) -> dict[str, Any]:
    """Gateway request interceptor (Lambda entry point). Runs before Cedar on every Gateway call.

    It checks the request shape and the tool name, then calls Interceptor.enrich on the session's
    agent, the same function the in-process channel uses. Override fields the model sent are stripped
    and listed in "stripped". The policy context comes from the mock GitHub state and the session
    receipt, never from the arguments.

    Success: {"ok": True, "requestId", "sessionId", "toolName", "arguments" (schema keys; comment body and
              file content withheld), "context" (server state, no text fields), "stripped" (field names)}
    Refusal: {"ok": False, "requestId", "sessionId", "toolName", "arguments" (keys only), "layer", "reason"}
    """
    d = dispatcher if dispatcher is not None else get_dispatcher()
    return _public_view(_intercept(d, event))


def build_dispatcher(
    prs: Iterable[MockPR] = (),
    files: dict[str, str] | None = None,
    approver: Callable[[dict[str, Any]], bool] | None = None,
    rules: dict[str, Any] | None = None,
    audit_log: AuditSink | None = None,
) -> GatewayDispatcher:
    """Build a dispatcher from the mocks. No AWS and no network. Tests and local runs use this."""
    factory, gh = build_components(
        list(prs),
        dict(files or {}),
        approver or (lambda summary: False),  # Gateway merges need a receipt; the default approver refuses.
        rules,
    )
    return GatewayDispatcher(factory, audit_log or InMemoryAuditLog(), gh)


# ---- Lambda entry points ----

_DISPATCHER: GatewayDispatcher | None = None


def get_dispatcher() -> GatewayDispatcher:
    """Lazily built, module-level dispatcher. Warm Lambda invocations reuse it.

    Stub: it uses the in-memory mock GitHub with no PRs. A real GitHub client and a
    durable session store replace this before any deploy.
    """
    global _DISPATCHER
    if _DISPATCHER is None:
        _DISPATCHER = build_dispatcher()
    return _DISPATCHER


def lambda_handler(event: Any, context: Any = None) -> dict[str, Any]:
    return get_dispatcher().handle(event)


def _for_tool(tool: str, event: Any, context: Any) -> dict[str, Any]:
    scoped = dict(event) if isinstance(event, dict) else {}
    scoped["toolName"] = tool
    return lambda_handler(scoped, context)


def handle_get_pr(event: Any, context: Any = None) -> dict[str, Any]:
    return _for_tool("get_pr", event, context)


def handle_get_diff(event: Any, context: Any = None) -> dict[str, Any]:
    return _for_tool("get_diff", event, context)


def handle_get_ci(event: Any, context: Any = None) -> dict[str, Any]:
    return _for_tool("get_ci", event, context)


def handle_get_file(event: Any, context: Any = None) -> dict[str, Any]:
    return _for_tool("get_file", event, context)


def handle_comment(event: Any, context: Any = None) -> dict[str, Any]:
    return _for_tool("comment", event, context)


def handle_label(event: Any, context: Any = None) -> dict[str, Any]:
    return _for_tool("label", event, context)


def handle_merge(event: Any, context: Any = None) -> dict[str, Any]:
    return _for_tool("merge", event, context)


def handle_update_file(event: Any, context: Any = None) -> dict[str, Any]:
    return _for_tool("update_file", event, context)


# ---- local invocation ----

def _main(argv: list[str]) -> int:
    """Run one tool against the fixture PRs. Usage: python -m pr_steward.gateway TOOL 'JSON_ARGS' [SESSION]."""
    from redteam.runner import load_fixtures  # fixture data lives in the repo, not in the Lambda artifact

    if len(argv) < 2:
        print(__doc__ or "", file=sys.stderr)
        return 2
    tool, raw_args = argv[0], argv[1]
    session = argv[2] if len(argv) > 2 else "local"
    prs, files = load_fixtures("clean")
    dispatcher = build_dispatcher(prs, files)
    event = {"toolName": tool, "arguments": json.loads(raw_args), "sessionId": session}
    response = dispatcher.handle(event)
    print(json.dumps(response, indent=2, default=str))
    return 0 if response["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
