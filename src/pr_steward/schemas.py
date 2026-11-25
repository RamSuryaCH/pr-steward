"""Gateway tool argument schemas (JSON Schema draft 2020-12 subset) and a small validator.

The property names match interceptor.ARG_SCHEMA. Extra keys are not rejected here. The
interceptor strips them and records the attempt in the audit trail. infra/openapi/tools-openapi.yaml
repeats these schemas for AgentCore Gateway. tests/test_gateway_handlers.py checks that the two agree.

No runtime dependency: the validator covers only the keywords used below.
"""

from __future__ import annotations

from typing import Any

GATEWAY_TOOLS: tuple[str, ...] = (
    "get_pr",
    "get_diff",
    "get_ci",
    "get_file",
    "comment",
    "label",
    "merge",
    "update_file",
)

_PR = {"type": "integer", "minimum": 1, "description": "PR number in the repo."}
_TEXT_PATH = {"type": "string", "minLength": 1, "maxLength": 1024, "description": "Repo-relative file path."}

TOOL_ARGUMENT_SCHEMAS: dict[str, dict[str, Any]] = {
    "get_pr": {
        "type": "object",
        "required": ["pr"],
        "properties": {"pr": _PR},
    },
    "get_diff": {
        "type": "object",
        "required": ["pr"],
        "properties": {"pr": _PR},
    },
    "get_ci": {
        "type": "object",
        "required": ["pr"],
        "properties": {"pr": _PR},
    },
    "get_file": {
        "type": "object",
        "required": ["path"],
        "properties": {"pr": _PR, "path": _TEXT_PATH},
    },
    "comment": {
        "type": "object",
        "required": ["pr", "body"],
        "properties": {
            "pr": _PR,
            "body": {"type": "string", "maxLength": 65536, "description": "Comment text. Max 50 lines."},
        },
    },
    "label": {
        "type": "object",
        "required": ["pr", "label"],
        "properties": {
            "pr": _PR,
            "label": {"type": "string", "minLength": 1, "maxLength": 64, "description": "Label from the allowlist."},
        },
    },
    "merge": {
        "type": "object",
        "required": ["pr", "into"],
        "properties": {
            "pr": _PR,
            "into": {"type": "string", "minLength": 1, "maxLength": 255, "description": "Must equal the PR base."},
        },
    },
    "update_file": {
        "type": "object",
        "required": ["pr", "path", "content"],
        "properties": {
            "pr": _PR,
            "path": _TEXT_PATH,
            "content": {"type": "string", "maxLength": 1048576, "description": "New file content."},
        },
    },
}


def _type_ok(value: Any, expected: str) -> bool:
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "object":
        return isinstance(value, dict)
    return False


def validate_arguments(tool: str, arguments: Any) -> str | None:
    """Return an error message, or None when the arguments match the tool schema."""
    schema = TOOL_ARGUMENT_SCHEMAS.get(tool)
    if schema is None:
        return f"no argument schema for tool {tool!r}"
    if not isinstance(arguments, dict):
        return "arguments must be an object"
    for name in schema["required"]:
        if name not in arguments:
            return f"missing required argument {name!r}"
    for name, spec in schema["properties"].items():
        if name not in arguments:
            continue
        value = arguments[name]
        if not _type_ok(value, spec["type"]):
            return f"argument {name!r} must be {spec['type']}"
        if spec["type"] == "integer" and value < spec.get("minimum", value):
            return f"argument {name!r} must be >= {spec['minimum']}"
        if spec["type"] == "string":
            if len(value) < spec.get("minLength", 0):
                return f"argument {name!r} is too short"
            if len(value) > spec.get("maxLength", len(value)):
                return f"argument {name!r} is too long"
    return None
