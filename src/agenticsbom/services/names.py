"""Package names: normalising them, and mapping a distribution to its import name.

Pure logic, no file and no network, so it sits in `services` and both `tools` and the
analysis can use it.

The hard part is that a distribution is installed under one name and imported under
another: `PyYAML` is imported as `yaml`, `Pillow` as `PIL`, `beautifulsoup4` as `bs4`.
Three levels, from most to least sure:

1. a maintained alias table, for the well-known mismatches;
2. the usual convention, `-` and `.` becoming `_`, returned as a **convention** and not
   as a fact, because it is right most of the time and not always;
3. otherwise nothing, and the reachability stays `UNKNOWN`.

A name obtained by convention is marked as such, so a finding can state it as a
limitation instead of presenting a guess as evidence.
"""
from __future__ import annotations

from agenticsbom.runtime.inventory import canonical

#: Distributions whose import name cannot be derived from their name (decision D6).
#: Short on purpose, and meant to grow when the corpus shows a new case.
IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "python-dateutil": ("dateutil",),
    "python-dotenv": ("dotenv",),
    "pyjwt": ("jwt",),
    "pycryptodome": ("Crypto",),
    "opencv-python": ("cv2",),
    "msgpack-python": ("msgpack",),
    "protobuf": ("google",),
    "attrs": ("attr", "attrs"),
    "setuptools": ("setuptools", "pkg_resources"),
    "typing-extensions": ("typing_extensions",),
    "mysqlclient": ("MySQLdb",),
    "psycopg2-binary": ("psycopg2",),
    "google-api-python-client": ("googleapiclient",),
    "ruamel-yaml": ("ruamel",),
}


def import_names(distribution: str) -> tuple[tuple[str, ...], str]:
    """`(names, how)` where `how` is ALIAS_TABLE, CONVENTION or UNKNOWN."""
    key = canonical(distribution)
    if key in IMPORT_ALIASES:
        return IMPORT_ALIASES[key], "ALIAS_TABLE"
    if not key:
        return (), "UNKNOWN"
    return (key.replace("-", "_"),), "CONVENTION"


__all__ = ["IMPORT_ALIASES", "canonical", "import_names"]
