from __future__ import annotations

import re
import unicodedata

# Invisible characters frequently used to break naive substring/regex filters.
_ZERO_WIDTH_TRANS = str.maketrans(
    "",
    "",
    "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad\u034f",
)

# Common Cyrillic/Greek lookalikes mapped to ASCII equivalents.
_CONFUSABLES_TRANS = str.maketrans(
    {
        "\u0430": "a", "\u0410": "A",
        "\u0435": "e", "\u0415": "E",
        "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P",
        "\u0441": "c", "\u0421": "C",
        "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X",
        "\u0456": "i", "\u0406": "I",
        "\u043a": "k", "\u041a": "K",
        "\u043c": "m", "\u041c": "M",
        "\u0442": "t", "\u0422": "T",
        "\u03b1": "a", "\u03bf": "o", "\u03b5": "e",
    }
)

_WHITESPACE_RE = re.compile(r"\s+")

_DIGIT_WORDS: dict[str, str] = {
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

# Match runs of at least 4 spoken digit words (allowing "oh" inside a run).
_SPOKEN_DIGIT_RUN_RE = re.compile(
    r"\b(?:(?:zero|one|two|three|four|five|six|seven|eight|nine|oh)(?:\s+|[-,]+)){3,}"
    r"(?:zero|one|two|three|four|five|six|seven|eight|nine|oh)\b",
    re.IGNORECASE,
)


def normalize_text(text: str) -> str:
    """Normalize Unicode, strip zero-width chars, fold homoglyphs, collapse whitespace."""
    if not text:
        return ""
    if text.isascii():
        return _WHITESPACE_RE.sub(" ", text).strip()

    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = cleaned.translate(_ZERO_WIDTH_TRANS)
    cleaned = cleaned.translate(_CONFUSABLES_TRANS)
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def _replace_spoken_run(match: re.Match[str]) -> str:
    tokens = re.split(r"[\s,-]+", match.group(0).lower())
    digits: list[str] = []
    for tok in tokens:
        if tok == "oh":
            digits.append("0")
        elif tok in _DIGIT_WORDS:
            digits.append(_DIGIT_WORDS[tok])
    return "".join(digits)


def fold_spoken_digits(normalized: str) -> str:
    """Convert contiguous spoken digit sequences into numeric strings for PII checks."""
    if not normalized:
        return ""
    return _SPOKEN_DIGIT_RUN_RE.sub(_replace_spoken_run, normalized)
