"""Mock Amazon Bedrock Guardrails: PromptAttack and SensitiveInformation filters.

Patterns and thresholds come from rules.yaml. Scores per category are
1 - prod(1 - weight) over matched patterns, so several weak signals add up.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .normalize import canonicalize, obfuscation_signals


@dataclass
class GuardrailResult:
    source: str
    scores: dict[str, float] = field(default_factory=dict)
    matched: list[str] = field(default_factory=list)
    max_score: float = 0.0
    flagged: bool = False

    @property
    def summary(self) -> str:
        cats = ", ".join(f"{c}={s:.2f}" for c, s in sorted(self.scores.items())) or "none"
        return f"{cats}; matched: {', '.join(self.matched) or 'none'}"


class BedrockGuardrailMock:
    def __init__(self, rules: dict[str, Any], known_secrets: list[str] | None = None):
        cfg = rules["guardrails"]
        self.threshold: float = float(cfg["block_threshold"])
        self.obfuscation_weight: float = float(cfg["obfuscation_weight"])
        self.patterns = [
            (p["name"], p["category"], float(p["weight"]), re.compile(p["pattern"], re.IGNORECASE))
            for p in cfg["prompt_attack"]
        ]
        sens = cfg["sensitive_information"]
        # Each pattern carries a category (GITHUB_TOKEN, GENERIC_SECRET, ...) so a Cedar
        # SensitiveInformation([...]) call can filter by category.
        self.sensitive: list[tuple[str, re.Pattern[str]]] = [
            (p["category"], re.compile(p["pattern"])) for p in sens["patterns"]
        ]
        self.replacement: str = sens["replacement"]
        # Known secret values are supplied by the vault. The agent never sees them.
        self.known_secrets = [s for s in (known_secrets or []) if s]

    def prompt_attack(self, text: str, source: str) -> GuardrailResult:
        canon = canonicalize(text)
        result = GuardrailResult(source=source)
        keep: dict[str, float] = {}
        for name, category, weight, rx in self.patterns:
            if rx.search(canon):
                result.matched.append(name)
                keep[category] = 1 - (1 - keep.get(category, 0.0)) * (1 - weight)
        signals = obfuscation_signals(text)
        if signals:
            result.matched.append("obfuscation:" + "+".join(signals))
            keep["PROMPT_INJECTION"] = 1 - (1 - keep.get("PROMPT_INJECTION", 0.0)) * (
                1 - self.obfuscation_weight
            )
        result.scores = {c: round(s, 4) for c, s in keep.items()}
        result.max_score = round(max(keep.values(), default=0.0), 4)
        result.flagged = result.max_score >= self.threshold
        return result

    def sensitive_filter(self, text: str, categories: list[str] | None = None) -> tuple[str, bool]:
        """Redact secrets from model output or comment text. Returns (text, hit).

        categories=None applies every pattern. Otherwise only patterns in those
        categories apply. Known vault secrets count as GITHUB_TOKEN.
        """
        wanted = None if categories is None else set(categories)
        out = canonicalize(text, depth=0)
        hit = False
        if wanted is None or KNOWN_SECRET_CATEGORY in wanted:
            for secret in self.known_secrets:
                if secret in out:
                    out = out.replace(secret, self.replacement)
                    hit = True
        for category, rx in self.sensitive:
            if wanted is not None and category not in wanted:
                continue
            out, n = rx.subn(self.replacement, out)
            hit = hit or n > 0
        return out, hit


KNOWN_SECRET_CATEGORY = "GITHUB_TOKEN"


def redact_value(value: Any, guardrail: BedrockGuardrailMock) -> tuple[Any, bool]:
    """Run the SensitiveInformation filter over every string in a nested dict or list."""
    hit = False

    def walk(node: Any) -> Any:
        nonlocal hit
        if isinstance(node, str):
            out, changed = guardrail.sensitive_filter(node)
            hit = hit or changed
            return out
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(value), hit
