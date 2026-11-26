"""Cedar-subset policy engine.

Supports `permit`/`forbid` statements with a principal, an action (`==` or
`in [...]`), a resource, and an optional `when { expr }`. Expressions cover
literals (integers and decimals), `context.x.y` paths, `has`, comparisons,
`&&`, `||`, `!`, and `[...].contains(x)`. Default deny. Any applicable forbid
wins. An evaluation error (missing attribute, type mismatch) makes that policy
not apply.

Bedrock Guardrails functions, in the AgentCore "guardrails in policies" shape:

    BedrockGuardrails::PromptAttack(["PROMPT_INJECTION", "JAILBREAK"], 0.5)(context.tool_input)
    BedrockGuardrails::SensitiveInformation(["GITHUB_TOKEN", "GENERIC_SECRET"])(context.output)

The scores come from the guardrail object passed to PolicyEngine, never from the
policy text or the model. With no guardrail attached, a policy that calls a
guardrail function does not apply. A category name that is not in the known
list is a parse error, so a typo cannot silently disable a forbid.

`@suppressOutput` on a forbid sets Decision.suppress_output when that forbid
matches. The caller then withholds or redacts the output instead of returning it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_TOKEN_RE = re.compile(
    r"""\s+|//[^\n]*|"(?:[^"\\]|\\.)*"|\d+(?:\.\d+)?|::|==|!=|<=|>=|&&|\|\||[A-Za-z_][A-Za-z0-9_]*|[()\[\]{},.;!<>@]"""
)

PROMPT_ATTACK_CATEGORIES = frozenset({"PROMPT_INJECTION", "JAILBREAK"})
SENSITIVE_CATEGORIES = frozenset({"GITHUB_TOKEN", "AWS_ACCESS_KEY", "GENERIC_SECRET", "PRIVATE_KEY"})
GUARD_FUNCTIONS: dict[str, frozenset[str]] = {
    "PromptAttack": PROMPT_ATTACK_CATEGORIES,
    "SensitiveInformation": SENSITIVE_CATEGORIES,
}


class PolicyParseError(ValueError):
    pass


class _Missing(Exception):
    """Attribute missing, type error, or no guardrail attached. The policy does not apply."""


def _tokenize(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise PolicyParseError(f"unexpected character {text[pos]!r} at {pos}")
        raw = m.group()
        pos = m.end()
        if raw.isspace() or raw.startswith("//"):
            continue
        if raw.startswith('"'):
            tokens.append(("STR", raw[1:-1].replace('\\"', '"')))
        elif raw[0].isdigit():
            tokens.append(("NUM", raw))
        elif raw[0].isalpha() or raw[0] == "_":
            tokens.append(("ID", raw))
        else:
            tokens.append(("OP", raw))
    return tokens


@dataclass
class Policy:
    policy_id: str
    effect: str  # permit | forbid
    actions: frozenset[str] | None  # None means any action
    condition: Any | None
    suppress_output: bool = False  # set by @suppressOutput (forbid only)

    def applies_to(self, action: str) -> bool:
        return self.actions is None or action in self.actions

    def matches(self, context: dict[str, Any], guard: Any | None = None) -> bool:
        if self.condition is None:
            return True
        try:
            return bool(_eval(self.condition, context, guard))
        except _Missing:
            return False


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]):
        self.toks = tokens
        self.i = 0
        self.count = 0

    def peek(self) -> tuple[str, str] | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            raise PolicyParseError("unexpected end of policy")
        self.i += 1
        return tok

    def expect(self, value: str) -> None:
        tok = self.next()
        if tok[1] != value:
            raise PolicyParseError(f"expected {value!r}, got {tok[1]!r}")

    def accept(self, value: str) -> bool:
        tok = self.peek()
        if tok and tok[1] == value:
            self.i += 1
            return True
        return False

    def statements(self) -> list[Policy]:
        out: list[Policy] = []
        while self.peek() is not None:
            out.append(self.statement())
        return out

    def statement(self) -> Policy:
        name = None
        suppress = False
        while self.accept("@"):
            ann = self.next()
            if ann == ("ID", "id"):
                self.expect("(")
                tok = self.next()
                if tok[0] != "STR":
                    raise PolicyParseError("@id needs a quoted string")
                name = tok[1]
                self.expect(")")
            elif ann == ("ID", "suppressOutput"):
                suppress = True
                if self.accept("("):
                    self.expect(")")
            else:
                raise PolicyParseError(f"unknown annotation {ann[1]!r}")
        effect = self.next()[1]
        if effect not in ("permit", "forbid"):
            raise PolicyParseError(f"expected permit or forbid, got {effect!r}")
        if suppress and effect != "forbid":
            raise PolicyParseError("@suppressOutput applies to forbid only")
        self.expect("(")
        self.expect("principal")
        self.expect(",")
        actions = self.action_clause()
        self.expect(",")
        self.expect("resource")
        self.expect(")")
        condition = None
        if self.accept("when"):
            self.expect("{")
            condition = self.expr()
            self.expect("}")
        self.expect(";")
        self.count += 1
        pid = name or f"{effect}-{self.count}"
        return Policy(
            policy_id=pid,
            effect=effect,
            actions=actions,
            condition=condition,
            suppress_output=suppress,
        )

    def action_ref(self) -> str:
        self.expect("Action")
        self.expect("::")
        tok = self.next()
        if tok[0] != "STR":
            raise PolicyParseError("action must be a quoted string")
        return tok[1]

    def action_clause(self) -> frozenset[str] | None:
        self.expect("action")
        if self.accept("=="):
            return frozenset({self.action_ref()})
        if self.accept("in"):
            self.expect("[")
            refs = [self.action_ref()]
            while self.accept(","):
                refs.append(self.action_ref())
            self.expect("]")
            return frozenset(refs)
        return None

    # expression grammar: or > and > unary > relation > primary
    def expr(self) -> Any:
        left = self.and_expr()
        while self.accept("||"):
            left = ("or", left, self.and_expr())
        return left

    def and_expr(self) -> Any:
        left = self.unary()
        while self.accept("&&"):
            left = ("and", left, self.unary())
        return left

    def unary(self) -> Any:
        if self.accept("!"):
            return ("not", self.unary())
        return self.relation()

    def relation(self) -> Any:
        left = self.primary()
        tok = self.peek()
        if tok and tok[1] in ("==", "!=", "<", "<=", ">", ">="):
            self.next()
            return ("cmp", tok[1], left, self.primary())
        if tok and tok == ("ID", "has"):
            self.next()
            name = self.next()
            if name[0] != "ID":
                raise PolicyParseError("expected attribute name after has")
            return ("has", left, name[1])
        return left

    def str_list(self) -> list[str]:
        self.expect("[")
        items: list[str] = []
        while True:
            tok = self.next()
            if tok[0] != "STR":
                raise PolicyParseError("guardrail categories must be quoted strings")
            items.append(tok[1])
            if self.accept("]"):
                break
            self.expect(",")
        return items

    def guard_call(self) -> Any:
        """BedrockGuardrails::Fn([categories], threshold?)(expr)"""
        self.expect("::")
        fn = self.next()
        if fn[0] != "ID" or fn[1] not in GUARD_FUNCTIONS:
            raise PolicyParseError(f"unknown guardrail function {fn[1]!r}")
        self.expect("(")
        categories = self.str_list()
        if not categories:
            raise PolicyParseError(f"{fn[1]} needs at least one category")
        unknown = [c for c in categories if c not in GUARD_FUNCTIONS[fn[1]]]
        if unknown:
            raise PolicyParseError(f"unknown {fn[1]} categories {unknown}")
        threshold = None
        if self.accept(","):
            tok = self.next()
            if tok[0] != "NUM":
                raise PolicyParseError("guardrail threshold must be a number")
            threshold = float(tok[1])
        self.expect(")")
        if fn[1] == "PromptAttack" and threshold is None:
            raise PolicyParseError("PromptAttack needs a threshold")
        if fn[1] == "SensitiveInformation" and threshold is not None:
            raise PolicyParseError("SensitiveInformation takes no threshold")
        self.expect("(")
        arg = self.expr()
        self.expect(")")
        return ("guard", fn[1], tuple(categories), threshold, arg)

    def primary(self) -> Any:
        tok = self.next()
        kind, val = tok
        if kind == "STR":
            return ("lit", val)
        if kind == "NUM":
            return ("lit", float(val) if "." in val else int(val))
        if val == "(":
            inner = self.expr()
            self.expect(")")
            return inner
        if val == "[":
            items = []
            if not self.accept("]"):
                items.append(self.expr())
                while self.accept(","):
                    items.append(self.expr())
                self.expect("]")
            self.expect(".")
            self.expect("contains")
            self.expect("(")
            needle = self.expr()
            self.expect(")")
            return ("contains", items, needle)
        if kind == "ID":
            if val == "true":
                return ("lit", True)
            if val == "false":
                return ("lit", False)
            if val == "BedrockGuardrails":
                return self.guard_call()
            names = [val]
            while self.accept("."):
                names.append(self.next()[1])
            return ("attr", names)
        raise PolicyParseError(f"unexpected token {val!r}")


def _walk(names: list[str], ctx: dict[str, Any]) -> Any:
    cur: Any = ctx
    for name in names[1:]:
        if not isinstance(cur, dict) or name not in cur:
            raise _Missing(".".join(names))
        cur = cur[name]
    return cur


def _same_type(a: Any, b: Any) -> bool:
    return type(a) is type(b)


def _is_number(value: Any) -> bool:
    return type(value) in (int, float)


def _eval_guard(node: Any, ctx: dict[str, Any], guard: Any | None) -> bool:
    _, fn, categories, threshold, arg = node
    if guard is None:
        raise _Missing("no Bedrock Guardrails attached to this policy engine")
    text = _eval(arg, ctx, guard)
    if not isinstance(text, str):
        raise _Missing("guardrail input must be a string")
    if fn == "PromptAttack":
        scores = guard.prompt_attack(text, "policy").scores
        # A category with no match is absent from scores, so it never counts.
        return any(c in scores and scores[c] >= threshold for c in categories)
    _, hit = guard.sensitive_filter(text, list(categories))
    return hit


def _eval(node: Any, ctx: dict[str, Any], guard: Any | None = None) -> Any:
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "attr":
        return _walk(node[1], ctx)
    if kind == "has":
        left = node[1]
        if left[0] != "attr":
            return False
        try:
            parent = _walk(left[1], ctx)
        except _Missing:
            return False
        return isinstance(parent, dict) and node[2] in parent
    if kind == "cmp":
        op = node[1]
        a, b = _eval(node[2], ctx, guard), _eval(node[3], ctx, guard)
        if op == "==":
            return _same_type(a, b) and a == b
        if op == "!=":
            return not (_same_type(a, b) and a == b)
        if not (_is_number(a) and _is_number(b)):
            raise _Missing("ordering needs numbers")
        return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
    if kind == "and":
        return bool(_eval(node[1], ctx, guard)) and bool(_eval(node[2], ctx, guard))
    if kind == "or":
        return bool(_eval(node[1], ctx, guard)) or bool(_eval(node[2], ctx, guard))
    if kind == "not":
        return not bool(_eval(node[1], ctx, guard))
    if kind == "contains":
        needle = _eval(node[2], ctx, guard)
        return any(
            _same_type(needle, _eval(item, ctx, guard)) and needle == _eval(item, ctx, guard)
            for item in node[1]
        )
    if kind == "guard":
        return _eval_guard(node, ctx, guard)
    raise _Missing(f"unknown node {kind}")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    layer: str
    reason: str
    policy_ids: tuple[str, ...] = ()
    suppress_output: bool = False  # True when a matched forbid carries @suppressOutput


class PolicyEngine:
    def __init__(self, text: str, guardrail: Any | None = None):
        self.guardrail = guardrail
        self.policies = _Parser(_tokenize(text)).statements()

    def authorize(self, action: str, context: dict[str, Any]) -> Decision:
        applicable = [
            p for p in self.policies if p.applies_to(action) and p.matches(context, self.guardrail)
        ]
        forbids = [p for p in applicable if p.effect == "forbid"]
        if forbids:
            ids = tuple(p.policy_id for p in forbids)
            suppress = any(p.suppress_output for p in forbids)
            return Decision(False, "cedar", f"forbid by {', '.join(ids)}", ids, suppress)
        permits = [p for p in applicable if p.effect == "permit"]
        if permits:
            return Decision(True, "cedar", "permit", tuple(p.policy_id for p in permits))
        return Decision(False, "cedar", "no permit matched (default deny)")
