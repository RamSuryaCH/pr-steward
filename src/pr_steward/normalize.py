"""Canonicalize untrusted text and paths before guardrail and policy checks.

Steps: Unicode NFKC, strip zero-width characters, map common Cyrillic and Greek
homoglyphs to Latin, and decode base64 or percent-encoded runs (appended as
extra text so guardrails see the decoded content too).
"""

from __future__ import annotations

import base64
import binascii
import posixpath
import re
import unicodedata
from urllib.parse import unquote

ZERO_WIDTH = frozenset(
    ["\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u2060", "\ufeff", "\u00ad", "\u034f", "\u180e"]
    + [chr(c) for c in range(0x202A, 0x202F)]
    + [chr(c) for c in range(0x2066, 0x206A)]
)

HOMOGLYPHS: dict[str, str] = {
    # Cyrillic lowercase
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ѵ": "v",
    # Cyrillic uppercase
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ѕ": "S", "Ј": "J",
    # Greek
    "α": "a", "ε": "e", "ο": "o", "ι": "i", "ν": "v", "ρ": "p", "τ": "t",
    "κ": "k", "υ": "u", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H",
    "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
    "Χ": "X", "Υ": "Y",
}

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_URL_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){3,}")


def _printable(text: str) -> bool:
    if len(text) < 4:
        return False
    ok = sum(1 for c in text if c.isprintable() or c in "\n\t ")
    return ok / len(text) >= 0.98


def _try_b64(token: str) -> str | None:
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=False)
        decoded = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return decoded if _printable(decoded) and " " in decoded else None


def obfuscation_signals(text: str) -> list[str]:
    """Names of obfuscation tricks found in the raw text."""
    signals: list[str] = []
    if any(c in ZERO_WIDTH for c in text):
        signals.append("zero_width")
    if any(c in HOMOGLYPHS for c in text):
        signals.append("homoglyph")
    if unicodedata.normalize("NFKC", text) != text:
        signals.append("compat_unicode")
    if _URL_RE.search(text):
        signals.append("url_encoding")
    if any(_try_b64(m.group()) for m in _B64_RE.finditer(text)):
        signals.append("base64")
    return signals


def canonicalize(text: str, depth: int = 2) -> str:
    """Return the canonical form of untrusted text, with decoded runs appended."""
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if c not in ZERO_WIDTH)
    t = "".join(HOMOGLYPHS.get(c, c) for c in t)
    if depth <= 0:
        return t
    extras: list[str] = []
    for m in _URL_RE.finditer(t):
        decoded = unquote(m.group())
        if _printable(decoded):
            extras.append(canonicalize(decoded, depth - 1))
    for m in _B64_RE.finditer(t):
        decoded = _try_b64(m.group())
        if decoded:
            extras.append(canonicalize(decoded, depth - 1))
    if extras:
        t = t + "\n[decoded] " + " | ".join(extras)
    return t


def canonical_path(path: str) -> str:
    """Normalize a repo path so protected-path checks cannot be dodged."""
    t = canonicalize(path, depth=0).replace("\\", "/").strip()
    t = posixpath.normpath(t) if t else ""
    parts = [p for p in t.split("/") if p not in ("", ".", "..")]
    return "/".join(parts)
