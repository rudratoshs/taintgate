"""Text normalization used to defeat basic toxicity obfuscation.

The goal is cheap, dependency-free canonicalization so that simple evasions
(leetspeak, repeated characters, letters spaced out with punctuation) collapse
back onto the plain lexicon terms. It is deliberately conservative: it only
merges *single* characters that sit next to each other, so ordinary words such
as ``"skill"`` are never accidentally fused into something toxic.
"""

from __future__ import annotations

import re

#: character-level leetspeak fold applied before tokenization
_LEET = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
        "+": "t",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_RUN_RE = re.compile(r"(.)\1+")


def _squeeze(word: str) -> str:
    """Collapse runs of the same character to one (``"heeello" -> "helo"``)."""
    return _RUN_RE.sub(r"\1", word)


def _merge_singletons(tokens: list[str]) -> list[str]:
    """Fuse runs of >=2 consecutive single-character tokens into one word.

    This turns spaced / punctuated obfuscation such as ``"k i l l"`` or
    ``"k.i.l.l"`` (tokenized to ``["k", "i", "l", "l"]``) back into ``"kill"``
    while leaving genuine lone words (``"i"``, ``"a"``) untouched.
    """
    out: list[str] = []
    buf: list[str] = []

    def flush() -> None:
        if len(buf) >= 2:
            out.append("".join(buf))
        else:
            out.extend(buf)
        buf.clear()

    for tok in tokens:
        if len(tok) == 1:
            buf.append(tok)
        else:
            flush()
            out.append(tok)
    flush()
    return out


def normalize(text: str) -> list[str]:
    """Return a canonical list of word tokens for ``text``.

    Pipeline: lowercase -> leetspeak fold -> alphanumeric tokenization ->
    merge spaced-out single characters -> squeeze repeated characters.
    """
    folded = text.lower().translate(_LEET)
    tokens = _TOKEN_RE.findall(folded)
    merged = _merge_singletons(tokens)
    return [_squeeze(tok) for tok in merged]


def normalize_term(term: str) -> list[str]:
    """Normalize a lexicon phrase into the same token space as :func:`normalize`."""
    folded = term.lower().translate(_LEET)
    tokens = _TOKEN_RE.findall(folded)
    return [_squeeze(tok) for tok in tokens]
