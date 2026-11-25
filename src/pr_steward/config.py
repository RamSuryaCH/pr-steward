"""Load rules.yaml and the Cedar policy files, the source of truth for rules, policies and limits.

Cedar text lives in infra/cedar/*.cedar. load_rules() concatenates those files, sorted by
name, into rules["cedar_policies"]. Two environment variables override the default paths
(used when the code is packaged, for example in a Lambda artifact):
PR_STEWARD_RULES_PATH and PR_STEWARD_CEDAR_DIR.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

_ROOT = Path(__file__).resolve().parents[2]
RULES_PATH = Path(os.environ.get("PR_STEWARD_RULES_PATH", _ROOT / "rules.yaml"))
CEDAR_DIR = Path(os.environ.get("PR_STEWARD_CEDAR_DIR", _ROOT / "infra" / "cedar"))


def load_cedar_policies(directory: str | Path | None = None) -> str:
    """Concatenate every *.cedar file in the directory, sorted by file name."""
    target = Path(directory) if directory else CEDAR_DIR
    files = sorted(target.glob("*.cedar"))
    if not files:
        raise FileNotFoundError(f"no .cedar policy files in {target}")
    return "\n".join(f.read_text(encoding="utf-8") for f in files)


@lru_cache(maxsize=1)
def load_rules(path: str | None = None) -> dict[str, Any]:
    target = Path(path) if path else RULES_PATH
    with target.open("r", encoding="utf-8") as fh:
        rules: dict[str, Any] = yaml.safe_load(fh)
    rules["cedar_policies"] = load_cedar_policies()
    return rules
