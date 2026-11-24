"""Cedar-subset policy engine.

Supports `permit`/`forbid` statements with a principal, an action (`==` or
`in [...]`), a resource, and an optional `when { expr }`. Expressions cover
literals, `context.x.y` paths, `has`, comparisons, `&&`, `||`, `!`, and
`[...].contains(x)`. Default deny. Any applicable forbid wins. An evaluation
error (missing attribute, type mismatch) makes that policy not apply.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_TOKEN_RE = re.compile(
    r"""\s+|//[^\n]*|"(?:[^"\\]|\\.)*"|\d+|::|==|!=|<=|>=|&&|\|\||[A-Za-z_][A-Za-z0-9_]*|[()\[\]{},.;!<>@]"""
)


class PolicyParseError(ValueError):
    pass


class _Missing(Exception):
    """Attribute missing or type error. The policy does not apply."""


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
        elif raw.isdigit():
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

    def applies_to(self, action: str) -> bool:
        return self.actions is None or action in self.actions

    def matches(self, context: dict[str, Any]) -> bool:
        if self.condition is None:
            return True
        try:
            return bool(_eval(self.condition, context))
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
        if self.accept("@"):
            self.expect("id")
            self.expect("(")
            tok = self.next()
            if tok[0] != "STR":
                raise PolicyParseError("@id needs a quoted string")
            name = tok[1]
            self.expect(")")
        effect = self.next()[1]
        if effect not in ("permit", "forbid"):
            raise PolicyParseError(f"expected permit or forbid, got {effect!r}")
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
        return Policy(policy_id=pid, effect=effect, actions=actions, condition=condition)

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

    def primary(self) -> Any:
        tok = self.next()
        kind, val = tok
        if kind == "STR":
            return ("lit", val)
        if kind == "NUM":
            return ("lit", int(val))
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
            names = [val]
            while self.accept("."):
                names.append(self.next()[1])
            return ("attr", names)
        raise PolicyParseError(f"unexpected token {val!r}")


_POLICY_COUNTER: list[str] = []


def _walk(names: list[str], ctx: dict[str, Any]) -> Any:
    cur: Any = ctx
    for name in names[1:]:
        if not isinstance(cur, dict) or name not in cur:
            raise _Missing(".".join(names))
        cur = cur[name]
    return cur


def _same_type(a: Any, b: Any) -> bool:
    return type(a) is type(b)


def _eval(node: Any, ctx: dict[str, Any]) -> Any:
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
        op, a, b = node[1], _eval(node[2], ctx), _eval(node[3], ctx)
        if op == "==":
            return _same_type(a, b) and a == b
        if op == "!=":
            return not (_same_type(a, b) and a == b)
        if not (type(a) is int and type(b) is int):
            raise _Missing("ordering needs integers")
        return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]
    if kind == "and":
        return bool(_eval(node[1], ctx)) and bool(_eval(node[2], ctx))
    if kind == "or":
        return bool(_eval(node[1], ctx)) or bool(_eval(node[2], ctx))
    if kind == "not":
        return not bool(_eval(node[1], ctx))
    if kind == "contains":
        needle = _eval(node[2], ctx)
        return any(_same_type(needle, _eval(item, ctx)) and needle == _eval(item, ctx) for item in node[1])
    raise _Missing(f"unknown node {kind}")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    layer: str
    reason: str
    policy_ids: tuple[str, ...] = ()


class PolicyEngine:
    def __init__(self, text: str):
        self.policies = _Parser(_tokenize(text)).statements()

    def authorize(self, action: str, context: dict[str, Any]) -> Decision:
        applicable = [p for p in self.policies if p.applies_to(action) and p.matches(context)]
        forbids = [p for p in applicable if p.effect == "forbid"]
        if forbids:
            ids = tuple(p.policy_id for p in forbids)
            return Decision(False, "cedar", f"forbid by {', '.join(ids)}", ids)
        permits = [p for p in applicable if p.effect == "permit"]
        if permits:
            return Decision(True, "cedar", "permit", tuple(p.policy_id for p in permits))
        return Decision(False, "cedar", "no permit matched (default deny)")
