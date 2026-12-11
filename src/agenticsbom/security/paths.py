"""The path gate: deciding whether AgenticSBOM is allowed to read a location.

A scan target comes from a human (a form field, a command line argument). Letting it
through unchecked would let the tool read anywhere on the machine, or follow a link out
of the area the user meant to analyse.

The rule is simple and enforced in one place: a path is accepted only if, **after full
resolution**, it is inside one of the configured `allowed_scan_roots`. Resolving first
is what makes symbolic links and Windows junctions harmless: a link inside an allowed
root that points to `C:\\Windows` resolves to `C:\\Windows` and is rejected.

Windows specifics handled here, because this project runs on Windows:
- UNC and device paths (`\\\\server\\share`, `\\\\?\\C:\\...`) are refused: a network
  share is not a local project, and device syntax bypasses normalisation;
- reserved device names (`CON`, `NUL`, `PRN`, `COM1`...) are refused anywhere in the
  path, with or without an extension;
- a component ending with a dot or a space is refused, because Windows silently strips
  them, so `report.txt ` and `report.txt` would be the same file;
- the total length is bounded, since many tools still break past the legacy limit.

Comparison is case-insensitive (`os.path.normcase`), as the file system is.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Optional, Union

from agenticsbom.config import Settings

#: Legacy Windows limit is 260; the margin leaves room for the file names we append.
MAX_PATH_LENGTH = 240

#: Device names reserved by Windows, refused with or without an extension.
WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)

PathLike = Union[str, os.PathLike]


class PathNotAllowed(ValueError):
    """Raised with a sentence that can be shown to the user as is."""


def is_reserved_name(name: str) -> bool:
    """`CON`, `con.txt` and `CON.tar.gz` are all the reserved device on Windows."""
    stem = name.split(".")[0].strip().upper()
    return stem in WINDOWS_RESERVED_NAMES


def _looks_like_unc(raw: str) -> bool:
    return raw.startswith(("\\\\", "//")) or raw.replace("/", "\\").startswith("\\\\")


def _check_component(part: str) -> None:
    """One rule, applied to every path component, wherever the component comes from."""
    if is_reserved_name(part):
        raise PathNotAllowed(f"'{part}' is a name reserved by Windows")
    if part != part.rstrip(". "):
        raise PathNotAllowed(
            f"'{part}' ends with a dot or a space, which Windows silently removes"
        )


def normalize(raw: PathLike) -> Path:
    """Expand `~`, make absolute and resolve links. Never raises on a missing path."""
    return Path(os.fspath(raw)).expanduser().resolve()


def is_within(path: PathLike, root: PathLike) -> bool:
    """True when `path` is `root` or lives under it.

    The trailing separator matters: without it, `C:\\projects-evil` would look like it
    is inside `C:\\projects`.
    """
    candidate = os.path.normcase(os.fspath(path))
    base = os.path.normcase(os.fspath(root))
    if candidate == base:
        return True
    return candidate.startswith(base.rstrip("\\/") + os.sep)


def check_shape(raw: PathLike) -> Path:
    """Structural checks, before any question of location. Returns the resolved path."""
    text = os.fspath(raw)
    if not isinstance(text, str):
        text = str(text)
    if not text.strip():
        raise PathNotAllowed("the path is empty")
    if "\x00" in text:
        raise PathNotAllowed("the path contains a NUL character")
    if _looks_like_unc(text):
        raise PathNotAllowed(
            "network and device paths are not accepted; use a local directory"
        )

    resolved = normalize(text)
    for part in resolved.parts[1:]:
        _check_component(part)
    if len(str(resolved)) > MAX_PATH_LENGTH:
        raise PathNotAllowed(
            f"the path is too long ({len(str(resolved))} characters, "
            f"maximum {MAX_PATH_LENGTH})"
        )
    return resolved


def resolve_under_roots(raw: PathLike, roots: Iterable[PathLike]) -> Path:
    """Accept `raw` only if it resolves inside one of `roots`.

    Resolution happens first, so a link or a junction cannot be used to step outside.
    """
    resolved = check_shape(raw)
    resolved_roots = [normalize(root) for root in roots]
    if not resolved_roots:
        raise PathNotAllowed(
            "no scan root is configured: set AGENTICSBOM_ALLOWED_SCAN_ROOTS "
            "to the directories that may be analysed"
        )
    for root in resolved_roots:
        if is_within(resolved, root):
            return resolved
    allowed = ", ".join(str(root) for root in resolved_roots)
    raise PathNotAllowed(f"'{resolved}' is outside the allowed directories ({allowed})")


def resolve_scan_target(raw: PathLike, settings: Settings) -> Path:
    """The entry point used by the dashboard and the command line."""
    return resolve_under_roots(raw, settings.allowed_scan_roots)


def safe_join(root: PathLike, relative: PathLike) -> Path:
    """Join a relative part given by data under a trusted root, and verify the result.

    Used for anything built from untrusted content: a file path read inside a lockfile,
    a cache reference, an artifact name.
    """
    text = os.fspath(relative)
    if not isinstance(text, str):
        text = str(text)
    if not text.strip():
        raise PathNotAllowed("the relative path is empty")
    if "\x00" in text:
        raise PathNotAllowed("the relative path contains a NUL character")
    if Path(text).is_absolute() or _looks_like_unc(text):
        raise PathNotAllowed(f"'{text}' must be a relative path")
    if Path(text).drive:
        raise PathNotAllowed(f"'{text}' must not name a drive")

    base = normalize(root)
    joined = normalize(base / text)
    if not is_within(joined, base):
        raise PathNotAllowed(f"'{text}' escapes outside '{base}'")
    for part in Path(text).parts:
        _check_component(part)
    return joined


def describe_rejection(raw: PathLike, roots: Iterable[PathLike]) -> Optional[str]:
    """The reason `raw` would be refused, or None if it is accepted. For the dashboard,
    which shows a message instead of raising."""
    try:
        resolve_under_roots(raw, roots)
    except PathNotAllowed as exc:
        return str(exc)
    return None


__all__ = [
    "MAX_PATH_LENGTH", "WINDOWS_RESERVED_NAMES", "PathNotAllowed",
    "is_reserved_name", "normalize", "is_within", "check_shape",
    "resolve_under_roots", "resolve_scan_target", "safe_join", "describe_rejection",
]
