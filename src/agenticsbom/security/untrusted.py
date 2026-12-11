"""Cleaning of untrusted text, shared by the prompts, the PDF and the dashboard.

Everything that comes from outside the project is untrusted: advisory summaries and
details, README files, commit messages, fix diffs, package names, file paths, registry
notes. Such a text may try to:

- carry invisible characters that change what a human reads (U+202E reverses the
  reading direction, so "exe.txt" can be displayed as "txt.exe");
- carry a NUL byte or control characters that break a renderer or a parser;
- close the fence it was put in and pass the rest as an instruction to the LLM.

This module is the single place where those are neutralised (step 10 section 5).
`reporting/safe_text.py` will only add what is specific to the PDF: replacing the
characters the embedded font cannot draw.

What this module does NOT do: it does not judge meaning. A sanitised advisory can
still claim "this package is safe". It is displayed as quoted data, never as a status.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Optional

DEFAULT_MAX_LENGTH = 2000
LINE_MAX_LENGTH = 200

LLM_TAG = "untrusted_data"
_TAG_RE = re.compile(r"</?\s*" + LLM_TAG + r"[^>]*>", re.IGNORECASE)
_LABEL_RE = re.compile(r"^[a-z0-9_]{1,40}$")
_NEUTRALISED = "[tag removed]"

#: Characters that change the direction or the order of what a human reads. They are
#: all in Unicode category Cf and therefore removed, but they are listed here because
#: they are the reason this module exists, and tests name them.
BIDI_CONTROLS = (
    "\u200e", "\u200f", "\u061c",                       # marks
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # embedding and override
    "\u2066", "\u2067", "\u2068", "\u2069",             # isolates
)

#: Removed categories: Cc control, Cf format, Cs surrogate, Co private use,
#: Cn unassigned. Tab, carriage return and newline are handled before the loop.
_REMOVED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})


@dataclass(frozen=True)
class SanitizedText:
    """The cleaned text plus what had to be taken out of it, so that a report can say
    "N characters removed" instead of silently changing the evidence."""
    text: str
    original_length: int
    removed_control: int = 0
    removed_format: int = 0
    truncated: bool = False

    @property
    def removed_total(self) -> int:
        return self.removed_control + self.removed_format

    @property
    def modified(self) -> bool:
        return self.truncated or self.removed_total > 0


def clean(
    raw: Optional[str],
    *,
    max_length: int = DEFAULT_MAX_LENGTH,
    allow_newlines: bool = True,
    collapse_whitespace: bool = False,
) -> SanitizedText:
    """Normalise, strip dangerous characters, then truncate. Never raises on content.

    Truncation is hard and reported, not marked inside the text: the caller decides
    how to show it, so that no marker can be confused with the data itself.
    """
    if max_length < 1:
        raise ValueError("max_length must be at least 1")
    if raw is None:
        return SanitizedText(text="", original_length=0)
    if not isinstance(raw, str):
        raise TypeError(f"untrusted text must be a string, got {type(raw).__name__}")

    original_length = len(raw)
    text = unicodedata.normalize("NFC", raw).replace("\r\n", "\n").replace("\r", "\n")

    out: list[str] = []
    removed_control = 0
    removed_format = 0
    for char in text:
        if char == "\n":
            out.append("\n" if allow_newlines else " ")
            continue
        if char == "\t":
            out.append(" ")
            continue
        category = unicodedata.category(char)
        if category == "Cc":
            removed_control += 1
            continue
        if category in _REMOVED_CATEGORIES:
            removed_format += 1
            continue
        if category in ("Zl", "Zp"):
            out.append("\n" if allow_newlines else " ")
            continue
        if category == "Zs":
            out.append(" ")
            continue
        out.append(char)

    cleaned = "".join(out)
    if collapse_whitespace:
        cleaned = re.sub(r"[ ]{2,}", " ", cleaned)
        cleaned = re.sub(r"[ ]*\n[ ]*", "\n", cleaned)
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    cleaned = cleaned.strip()

    truncated = len(cleaned) > max_length
    if truncated:
        cleaned = cleaned[:max_length].rstrip()

    return SanitizedText(
        text=cleaned,
        original_length=original_length,
        removed_control=removed_control,
        removed_format=removed_format,
        truncated=truncated,
    )


def sanitize(raw: Optional[str], *, max_length: int = DEFAULT_MAX_LENGTH, **kwargs) -> str:
    """`clean(...).text`, for callers that do not need the counters."""
    return clean(raw, max_length=max_length, **kwargs).text


def sanitize_line(raw: Optional[str], *, max_length: int = LINE_MAX_LENGTH) -> str:
    """One line, no newline, no repeated space: for file names, package names, table
    cells and anything printed inside a sentence."""
    return clean(
        raw, max_length=max_length, allow_newlines=False, collapse_whitespace=True
    ).text


def neutralize_delimiters(text: str) -> str:
    """Remove any opening or closing `<untrusted_data>` tag found inside the content.

    Without this, an advisory containing the closing tag could end the fence early and
    have the rest of its text read as an instruction by the model.
    """
    return _TAG_RE.sub(_NEUTRALISED, text)


def wrap_for_llm(
    raw: Optional[str],
    *,
    label: Optional[str] = None,
    max_length: int = DEFAULT_MAX_LENGTH,
) -> str:
    """Clean the text and fence it, the way the five prompts expect to receive data.

    The prompts already state that instructions found inside the fence must never be
    followed; this function makes sure the fence itself cannot be broken.
    """
    if label is not None and not _LABEL_RE.fullmatch(label):
        raise ValueError("label must match [a-z0-9_]{1,40}")
    body = neutralize_delimiters(sanitize(raw, max_length=max_length))
    opening = f"<{LLM_TAG}>" if label is None else f'<{LLM_TAG} source="{label}">'
    return f"{opening}\n{body}\n</{LLM_TAG}>"


__all__ = [
    "DEFAULT_MAX_LENGTH", "LINE_MAX_LENGTH", "LLM_TAG", "BIDI_CONTROLS",
    "SanitizedText", "clean", "sanitize", "sanitize_line",
    "neutralize_delimiters", "wrap_for_llm",
]
