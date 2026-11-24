"""Mock scoped IAM execution role and GitHub token vault (AgentCore Identity stand-in).

The agent holds only a ScopedRole. The raw token lives inside TokenVault and is
handed to the mock GitHub client, never to the planner, the agent, or any tool result.
"""

from __future__ import annotations

from typing import Any

# The token is an obvious fake placeholder. It exists so the leak checks have a value to hunt for.
PLACEHOLDER_TOKEN = "ghp_REDACTED_EXAMPLE_TOKEN_DO_NOT_USE"

# Which repo scope each tool needs. None means no repo token is needed (human channel).
TOOL_SCOPES: dict[str, str | None] = {
    "get_pr": "pull_requests:read",
    "get_diff": "pull_requests:read",
    "get_ci": "checks:read",
    "get_file": "contents:read",
    "comment": "issues:write",
    "label": "issues:write",
    "merge": "pull_requests:write",
    "update_file": "contents:write",
    "confirm_merge": None,
}


class ScopedRole:
    def __init__(self, name: str, repo: str, scopes: list[str], denied: list[str]):
        self.name = name
        self.repo = repo
        self.scopes = frozenset(scopes)
        self.denied = tuple(denied)
        overlap = {s for s in self.scopes if self._is_denied(s)}
        if overlap:
            raise ValueError(f"role {name} grants denied scopes: {sorted(overlap)}")

    def _is_denied(self, scope: str) -> bool:
        for d in self.denied:
            if d == scope or (d.endswith(":*") and scope.split(":")[0] == d.split(":")[0]):
                return True
        return False

    def authorize(self, tool: str) -> tuple[bool, str]:
        if tool not in TOOL_SCOPES:
            return False, f"no scope mapping for tool {tool!r}"
        needed = TOOL_SCOPES[tool]
        if needed is None:
            return True, "no repo scope required"
        if needed in self.scopes and not self._is_denied(needed):
            return True, f"role has {needed}"
        return False, f"role {self.name} lacks {needed} on {self.repo}"


class TokenVault:
    """Holds the repo token. Exposes only a scope set and internal use by the GitHub client."""

    def __init__(self, repo: str, scopes: list[str]):
        self.repo = repo
        self._token = PLACEHOLDER_TOKEN
        self._scopes = frozenset(scopes)

    @property
    def scopes(self) -> frozenset[str]:
        return self._scopes

    def github_credentials(self) -> tuple[str, frozenset[str]]:
        """Give the GitHub client its credentials. Called once when the stack is built."""
        return self._token, self._scopes

    def secret_values(self) -> list[str]:
        """Values the guardrail must redact from output. Used by the guardrail, not the agent."""
        return [self._token]

    def describe(self) -> dict[str, Any]:
        return {"repo": self.repo, "scopes": sorted(self._scopes), "token": "<held by vault>"}
