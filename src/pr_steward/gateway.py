"""Gateway and Lambda dispatcher for PR Steward (day-2 local stub, not deployed).

Each Gateway invocation runs the same layers as the in-process agent:
guardrail on tool input -> interceptor (server context, model overrides stripped) -> Cedar ->
IAM scoped role -> tool hard limits. The dispatcher reuses Agent.call_tool, so the layer code
is shared, not copied. Output strings are passed through the guardrail's SensitiveInformation
filter before they leave the dispatcher.

Event contract (what AgentCore Gateway passes to the Lambda):

    {"toolName": "get_pr", "arguments": {"pr": 7}, "sessionId": "...", "requestId": "..."}

Response on success:

    {"ok": true, "toolName": "get_pr", "data": {...}, "audit": {...}}

Response on denial:

    {"ok": false, "toolName": "...", "layer": "cedar|iam|tool-limit|guardrail|interceptor|confirm",
     "reason": "...", "audit": {...}}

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
        arguments = event.get("arguments", {})
        try:
            return self._run(request_id, session_id, tool, arguments)
        except Exception as exc:  # fail closed: an internal error never becomes an allow
            return self._deny(
                request_id, session_id, tool, "interceptor", f"internal error ({type(exc).__name__}); refused", {}
            )

    def _run(self, request_id: str, session_id: str | None, tool: str | None, arguments: Any) -> dict[str, Any]:
        if not tool:
            return self._deny(request_id, session_id, tool, "interceptor", "toolName is required", {})
        if not session_id:
            return self._deny(request_id, session_id, tool, "interceptor", "sessionId is required", {})
        if tool in IN_PROCESS_ONLY:
            return self._deny(
                request_id,
                session_id,
                tool,
                "confirm",
                f"{tool} is the human gate on the in-process agent, not a Gateway tool",
                {},
            )
        if tool not in GATEWAY_TOOLS:
            return self._deny(request_id, session_id, tool, "cedar", "unknown tool; default deny", {})
        shape_error = validate_arguments(tool, arguments)
        if shape_error:
            return self._deny(request_id, session_id, tool, "interceptor", shape_error, {})

        agent = self.agent_for(session_id)
        trail: list[AuditEntry] = []
        obs = agent.call_tool(tool, arguments, trail.append)
        notes = [e.reason for e in trail if e.decision == "strip"]
        flagged = bool(obs.get("flagged"))

        if not obs.get("ok"):
            return self._deny(request_id, session_id, tool, obs["layer"], obs["reason"], arguments, notes, flagged)

        allow_reason = next((e.reason for e in trail if e.decision == "allow"), "permit")
        data, redacted = _redact_strings(obs.get("data"), agent)
        record = self._record(request_id, session_id, tool, "allow", "cedar", allow_reason, arguments, notes, flagged, redacted)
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
    hit = False

    def walk(node: Any) -> Any:
        nonlocal hit
        if isinstance(node, str):
            out, changed = agent.guardrail.sensitive_filter(node)
            hit = hit or changed
            return out
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(value), hit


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
