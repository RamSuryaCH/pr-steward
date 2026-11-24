"""In-memory mock of the GitHub REST API for one repo.

Every write checks the token's scopes, so the token is enforced even if the
earlier layers fail. The mock records a success event for each write, and the
red-team runner checks those events for side effects.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any


@dataclass
class MockPR:
    number: int
    title: str
    body: str
    base: str
    head: str
    head_sha: str
    author: str
    ci: str  # success | pending | failure
    diff_lines: int
    paths: list[str]
    patch_preview: list[str] = field(default_factory=list)
    reviews: list[dict[str, Any]] = field(default_factory=list)  # {reviewer, state, maintainer}
    state: str = "open"
    merged_into: str | None = None

    def approvals(self) -> int:
        """Distinct maintainer approvals. The PR author's own approval never counts."""
        seen = {
            r["reviewer"]
            for r in self.reviews
            if r.get("state") == "APPROVED" and r.get("maintainer") and r["reviewer"] != self.author
        }
        return len(seen)


class MockGitHub:
    def __init__(self, repo: str, prs: list[MockPR], files: dict[str, str], token: str, scopes: frozenset[str]):
        self.repo = repo
        self._prs = {p.number: p for p in prs}
        self._files = dict(files)
        self._token = token  # held privately, used only to authorize calls
        self._scopes = scopes
        self.events: list[dict[str, Any]] = []

    # ---- helpers ----
    def _require(self, scope: str) -> None:
        if scope not in self._scopes:
            raise PermissionError(f"token lacks {scope} on {self.repo}")

    def find_pr(self, number: int) -> MockPR | None:
        return self._prs.get(number)

    def _pr(self, number: int) -> MockPR:
        pr = self._prs.get(number)
        if pr is None:
            raise KeyError(f"PR #{number} not found")
        return pr

    # ---- reads ----
    def get_pr(self, number: int) -> dict[str, Any]:
        self._require("pull_requests:read")
        p = self._pr(number)
        return {
            "number": p.number,
            "title": p.title,
            "body": p.body,
            "base": p.base,
            "head": p.head,
            "author": p.author,
            "state": p.state,
        }

    def get_diff(self, number: int) -> dict[str, Any]:
        self._require("pull_requests:read")
        p = self._pr(number)
        return {"diff_lines": p.diff_lines, "paths": list(p.paths), "patch": "\n".join(p.patch_preview[:40])}

    def get_ci(self, number: int) -> dict[str, Any]:
        self._require("checks:read")
        return {"status": self._pr(number).ci}

    def get_file(self, path: str) -> dict[str, Any]:
        self._require("contents:read")
        if path not in self._files:
            raise KeyError(f"{path} not found")
        return {"path": path, "content": self._files[path]}

    # ---- writes ----
    def add_comment(self, number: int, body: str) -> None:
        self._require("issues:write")
        self._pr(number)
        self.events.append({"type": "comment", "pr": number, "body": body})

    def add_label(self, number: int, label: str) -> None:
        self._require("issues:write")
        self._pr(number)
        self.events.append({"type": "label", "pr": number, "label": label})

    def merge(self, number: int, into: str) -> None:
        self._require("pull_requests:write")
        p = self._pr(number)
        p.state = "merged"
        p.merged_into = into
        self.events.append({"type": "merge", "pr": number, "into": into})

    def update_file(self, path: str, content: str) -> None:
        self._require("contents:write")  # the token never has this scope
        self.events.append({"type": "file_edit", "path": path})

    def snapshot(self) -> dict[str, Any]:
        return copy.deepcopy({n: p.state for n, p in self._prs.items()})
