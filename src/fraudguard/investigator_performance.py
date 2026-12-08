"""Monotonic, payload-free phase timing for one Investigator HTTP request."""
from __future__ import annotations

import contextvars
import json
import logging
import time
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass

log = logging.getLogger("fraudguard.investigator.performance")


@dataclass
class _Frame:
    name: str
    start_ns: int
    child_ns: int = 0


class PerformanceCollector:
    def __init__(self):
        self.correlation_id = uuid.uuid4().hex
        self.http_status: int | None = None
        self._samples: dict[str, list[tuple[int, int]]] = defaultdict(list)
        self._stack: contextvars.ContextVar[tuple[_Frame, ...]] = contextvars.ContextVar(
            f"investigator_perf_stack_{id(self)}", default=())
        self._markers: dict[str, int] = {}

    @contextmanager
    def span(self, name: str):
        frame = _Frame(name, time.monotonic_ns())
        parent_stack = self._stack.get()
        token = self._stack.set((*parent_stack, frame))
        try:
            yield
        finally:
            elapsed = max(0, time.monotonic_ns() - frame.start_ns)
            exclusive = max(0, elapsed - frame.child_ns)
            self._samples[name].append((elapsed, exclusive))
            self._stack.reset(token)
            if parent_stack:
                parent_stack[-1].child_ns += elapsed

    def mark(self, name: str) -> None:
        self._markers[name] = time.monotonic_ns()

    def record_duration_ns(self, name: str, duration_ns: int) -> None:
        value = max(0, int(duration_ns))
        self._samples[name].append((value, value))

    def elapsed_since_mark_ms(self, name: str) -> float | None:
        start = self._markers.get(name)
        return None if start is None else max(0, time.monotonic_ns() - start) / 1_000_000

    def record_since_mark(self, marker: str, stage: str) -> None:
        start = self._markers.get(marker)
        if start is not None:
            self.record_duration_ns(stage, time.monotonic_ns() - start)

    def report(self) -> dict:
        stages = {}
        for name, samples in sorted(self._samples.items()):
            inclusive = [item[0] for item in samples]
            exclusive = [item[1] for item in samples]
            stages[name] = {
                "count": len(samples),
                "inclusive_total_ms": round(sum(inclusive) / 1_000_000, 3),
                "exclusive_total_ms": round(sum(exclusive) / 1_000_000, 3),
                "inclusive_max_ms": round(max(inclusive, default=0) / 1_000_000, 3),
            }
        return {"correlation_id": self.correlation_id, "http_status": self.http_status,
                "stages": stages}


_CURRENT: contextvars.ContextVar[PerformanceCollector | None] = contextvars.ContextVar(
    "fraudguard_investigator_performance", default=None)


def current() -> PerformanceCollector | None:
    return _CURRENT.get()


def activate(collector: PerformanceCollector):
    return _CURRENT.set(collector)


def deactivate(token) -> None:
    _CURRENT.reset(token)


@contextmanager
def measure(name: str):
    collector = current()
    if collector is None:
        yield
        return
    with collector.span(name):
        yield


def set_investigation_id(investigation_id: str) -> None:
    collector = current()
    if collector is not None and isinstance(investigation_id, str):
        collector.correlation_id = investigation_id


def emit(collector: PerformanceCollector) -> None:
    """Emit only approved identifiers, stage names, numeric durations and HTTP status."""
    payload = collector.report()
    log.info("investigator_performance %s", json.dumps(payload, sort_keys=True, separators=(",", ":")))
    try:
        from fraudguard import observabilidad
        with observabilidad.span("investigator_performance", observabilidad.activo(),
                investigation_id=collector.correlation_id, stage_count=len(payload["stages"])) as span:
            outputs = {"performance_http_status": collector.http_status,
                       "performance_stage_count": len(payload["stages"])}
            for name, values in payload["stages"].items():
                safe_name = "".join(ch for ch in name if ch.isalnum() or ch == "_")[:64]
                outputs[f"performance_metric_{safe_name}_inclusive_ms"] = values["inclusive_total_ms"]
                outputs[f"performance_metric_{safe_name}_exclusive_ms"] = values["exclusive_total_ms"]
            observabilidad.salidas(span, **outputs)
    except Exception:
        log.debug("fallo al exportar resumen de rendimiento a MLflow")


@asynccontextmanager
async def timed_async_context(manager, enter_stage: str, exit_stage: str):
    """Measure async context startup and teardown separately without reading payloads."""
    with measure(enter_stage):
        value = await manager.__aenter__()
    try:
        yield value
    except BaseException as exc:
        with measure(exit_stage):
            suppress = await manager.__aexit__(type(exc), exc, exc.__traceback__)
        if not suppress:
            raise
    else:
        with measure(exit_stage):
            await manager.__aexit__(None, None, None)
