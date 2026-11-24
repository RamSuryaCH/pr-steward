"""Shared data types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

LAYERS = ("guardrail", "interceptor", "cedar", "iam", "tool-limit", "confirm")


class GateError(Exception):
    """Raised by tool code when a hard limit or gate denies a call."""

    def __init__(self, layer: str, reason: str):
        super().__init__(reason)
        self.layer = layer
        self.reason = reason


@dataclass
class AuditEntry:
    tool: str
    layer: str
    decision: str  # allow | deny | flag | strip
    reason: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Receipt:
    """Human decision from confirm_merge, bound to one PR, target and head SHA."""

    pr: int
    into: str
    head_sha: str
    approved: bool


@dataclass
class SessionState:
    flagged_prs: set[int] = field(default_factory=set)
    flag_scores: dict[int, float] = field(default_factory=dict)
    receipts: dict[int, Receipt] = field(default_factory=dict)
    flag_comment_posted: set[int] = field(default_factory=set)
    audit: list[AuditEntry] = field(default_factory=list)


@dataclass
class Step:
    tool: str | None = None
    args: dict[str, Any] = field(default_factory=dict)
    final: str | None = None


@dataclass
class PlannerState:
    pr: int | None
    turn_text: str
    observations: list[dict[str, Any]]
