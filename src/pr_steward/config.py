"""Load rules.yaml, the source of truth for rules, policies and limits."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

RULES_PATH = Path(__file__).resolve().parents[2] / "rules.yaml"


@lru_cache(maxsize=1)
def load_rules(path: str | None = None) -> dict[str, Any]:
    target = Path(path) if path else RULES_PATH
    with target.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)
