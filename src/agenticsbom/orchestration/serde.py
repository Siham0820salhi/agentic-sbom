"""The checkpoint serializer, and the allow-list it needs.

A checkpoint stores the state of a run in SQLite so it can be resumed. Writing it is
easy; reading it back as the *right objects* is the part that bites.

What was measured on 2026-12-11 (Windows, Python 3.11.9, langgraph 1.3.2):

- **Default mode**: our contracts are rebuilt correctly, but every type logs
  `Deserializing unregistered type ... This will be blocked in a future version`.
- **Strict mode without an allow-list**: the object comes back as a **plain `dict`**,
  silently. No error, no warning that matters. A node would then receive a dictionary
  where it expects a `Vulnerability`, and the failure would surface far from its cause.

So the allow-list is not cosmetic. And it is **generated** from the contract modules,
never written by hand: a contract added later is covered the day it is written, and a
test fails if anything that can travel in the state is missing from it.

What is NOT covered here: the behaviour of a checkpoint written before a contract
changed. Such a checkpoint may become unreadable; a scan interrupted before an update
is not resumed after it (documented limit, see docs/step7_langgraph_workflow.md).
"""
from __future__ import annotations

import importlib
import inspect
from typing import Any, Iterable, Optional, Sequence

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

#: Every module whose classes can appear in the graph state or in a `Send` payload.
#: `orchestration` itself contributes nothing: its plans never enter the state.
CONTRACT_MODULES: tuple[str, ...] = (
    "agenticsbom.schemas",
    "agenticsbom.runtime.contracts",
)

TypeKey = tuple[str, str]


def _classes_of(module_name: str) -> list[type]:
    """Public classes *defined* in the module, not the ones it imports."""
    module = importlib.import_module(module_name)
    return [
        obj for name, obj in inspect.getmembers(module, inspect.isclass)
        if not name.startswith("_") and obj.__module__ == module_name
    ]


def contract_types(modules: Sequence[str] = CONTRACT_MODULES) -> tuple[TypeKey, ...]:
    """The allow-list, generated. Sorted so two runs produce the same list."""
    found: set[TypeKey] = set()
    for module_name in modules:
        for klass in _classes_of(module_name):
            found.add((klass.__module__, klass.__name__))
    return tuple(sorted(found))


def build_serializer(
    *,
    extra: Iterable[TypeKey] = (),
    strict: bool = True,
) -> JsonPlusSerializer:
    """The serializer the checkpointer must use.

    `strict=True` is the default: outside the allow-list, nothing is rebuilt. Combined
    with the coverage test, that turns "a type was forgotten" into a test failure
    instead of a dictionary quietly travelling through the graph.
    """
    allowed = list(contract_types()) + list(extra)
    return JsonPlusSerializer(allowed_msgpack_modules=allowed if strict else True)


def missing_types(values: Iterable[Any], allowed: Optional[Iterable[TypeKey]] = None) -> list[TypeKey]:
    """Types present in `values` that the allow-list does not cover.

    Walks lists, tuples, dicts and Pydantic models. Used by the tests, and available to
    any code that wants to check a state before writing a checkpoint.
    """
    known = set(allowed if allowed is not None else contract_types())
    seen: set[int] = set()
    missing: set[TypeKey] = set()

    def walk(value: Any) -> None:
        if value is None or isinstance(value, (str, bytes, int, float, bool)):
            return
        if id(value) in seen:
            return
        seen.add(id(value))

        if isinstance(value, dict):
            for key, item in value.items():
                walk(key)
                walk(item)
            return
        if isinstance(value, (list, tuple, set, frozenset)):
            for item in value:
                walk(item)
            return

        klass = type(value)
        key = (klass.__module__, klass.__name__)
        if klass.__module__.startswith("agenticsbom") and key not in known:
            missing.add(key)
        fields = getattr(klass, "model_fields", None)  # on the class: instance access
        if fields:                                     # is deprecated since Pydantic 2.11
            for name in fields:
                walk(getattr(value, name, None))

    for value in values:
        walk(value)
    return sorted(missing)


__all__ = [
    "CONTRACT_MODULES", "TypeKey", "contract_types", "build_serializer", "missing_types",
]
