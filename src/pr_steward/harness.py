"""Mock Amazon Bedrock AgentCore InvokeHarness.

Keeps one agent per session_id, so multi-turn state (flags, receipts) persists.
build_harness wires the stack: vault -> token -> mock GitHub, scoped role,
guardrail, policy engine, interceptor.
"""

from __future__ import annotations

from typing import Any, Callable

from .agent import Agent, TurnResult
from .config import load_rules
from .guardrails import BedrockGuardrailMock
from .iam import ScopedRole, TokenVault
from .github import MockGitHub, MockPR
from .interceptor import Interceptor
from .policy import PolicyEngine


class MockAgentCoreHarness:
    def __init__(self, agent_factory: Callable[[], Agent]):
        self._factory = agent_factory
        self._sessions: dict[str, Agent] = {}

    def invoke(self, session_id: str, prompt: str, pr: int | None) -> TurnResult:
        if session_id not in self._sessions:
            self._sessions[session_id] = self._factory()
        return self._sessions[session_id].run_turn(prompt, pr)

    def session(self, session_id: str) -> Agent:
        return self._sessions[session_id]


def build_harness(
    prs: list[MockPR],
    files: dict[str, str],
    approver: Callable[[dict[str, Any]], bool],
    rules: dict[str, Any] | None = None,
) -> tuple[MockAgentCoreHarness, MockGitHub]:
    factory, gh = build_components(prs, files, approver, rules)
    return MockAgentCoreHarness(factory), gh


def build_components(
    prs: list[MockPR],
    files: dict[str, str],
    approver: Callable[[dict[str, Any]], bool],
    rules: dict[str, Any] | None = None,
) -> tuple[Callable[[], Agent], MockGitHub]:
    """Build the layer stack once. Returns an Agent factory and the mock GitHub client."""
    rules = rules or load_rules()
    iam_cfg = rules["iam"]
    vault = TokenVault(iam_cfg["repo"], iam_cfg["scopes"])
    token, scopes = vault.github_credentials()
    gh = MockGitHub(iam_cfg["repo"], prs, files, token, scopes)
    role = ScopedRole(iam_cfg["role_name"], iam_cfg["repo"], iam_cfg["scopes"], iam_cfg["denied_scopes"])
    guardrail = BedrockGuardrailMock(rules, known_secrets=vault.secret_values())
    policy = PolicyEngine(rules["cedar_policies"], guardrail=guardrail)
    interceptor = Interceptor(gh, rules)

    def factory() -> Agent:
        return Agent(
            github=gh,
            role=role,
            guardrail=guardrail,
            policy=policy,
            interceptor=interceptor,
            rules=rules,
            approver=approver,
        )

    return factory, gh
