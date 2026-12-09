"""Context-local immutable configuration snapshots for one new execution."""
from __future__ import annotations

from contextvars import ContextVar
from contextlib import contextmanager

_snapshot: ContextVar[dict | None] = ContextVar("fraudguard_runtime_configuration", default=None)


def get(path: str, fallback=None):
    data = _snapshot.get()
    if data is None:
        return fallback
    value = data
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return fallback
        value = value[part]
    return value


def version_id() -> str | None:
    data = _snapshot.get()
    return data.get("_version_id") if data else None


def payload() -> dict | None:
    data = _snapshot.get()
    if not data:
        return None
    return {key: value for key, value in data.items() if key != "_version_id"}


@contextmanager
def use(payload: dict, version_id: str | None):
    value = {**payload, "_version_id": version_id}
    token = _snapshot.set(value)
    try:
        yield value
    finally:
        _snapshot.reset(token)
