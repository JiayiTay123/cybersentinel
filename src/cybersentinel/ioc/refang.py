"""Reverse common "defanging" conventions.

Analysts and threat reports defang indicators (``evil[.]com``, ``hxxp://``) so
they cannot be clicked or auto-resolved by accident. Before extraction we
convert them back so ``evil[.]com`` and ``evil.com`` are recognised as the same
indicator, and remember that the source text was defanged.
"""

from __future__ import annotations

import re

# Bracketed/parenthesised separators: [.] (.) {.} [dot] (dot) [:] [@] etc.
_DOT = re.compile(r"[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]", re.IGNORECASE)
_COLON = re.compile(r"[\[\(\{]\s*:\s*[\]\)\}]")
_AT = re.compile(r"[\[\(\{]\s*(?:@|at)\s*[\]\)\}]", re.IGNORECASE)
_SCHEME = re.compile(r"\b(h[xX]{2}p)(s?)(?=\[?:|://)", re.IGNORECASE)


def refang(text: str) -> tuple[str, bool]:
    """Return ``(refanged_text, changed)``.

    Only unambiguous bracketed forms are reversed. A bare word ``dot`` is left
    alone, because "example dot com" in prose is too easy to misread.
    """
    result = _DOT.sub(".", text)
    result = _COLON.sub(":", result)
    result = _AT.sub("@", result)
    result = _SCHEME.sub(lambda m: "http" + m.group(2), result)
    return result, result != text
