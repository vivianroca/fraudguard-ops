"""Transporte HTTP con presupuesto por ejecución para inferencias OpenRouter.

La envoltura se instala debajo del cliente generado por el SDK. Cada ``send``
real, incluidos los redirects que httpx pudiera seguir, debe reservar presupuesto
antes de tocar el transporte subyacente. No registra URL, headers ni cuerpos.
"""
from __future__ import annotations

import contextvars
from contextlib import contextmanager
from email.utils import parsedate_to_datetime
import json
import logging
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

import httpx
from fraudguard.investigator_performance import measure as measure_performance

log = logging.getLogger(__name__)
_ACTIVE_RESOLUTION_RESERVATION = contextvars.ContextVar("active_resolution_reservation", default=None)


class RequestBudgetExceeded(RuntimeError):
    """No se permite emitir otra solicitud HTTP en esta ejecución."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class HttpRequestBudget:
    max_requests: int
    deadline: float
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _cancelled: threading.Event = field(default_factory=threading.Event, repr=False)
    _reserved: int = 0
    _requests: int = 0
    _responses_ok: int = 0
    _guardrails: int = 0
    _reason: Optional[str] = None
    _last_response: dict = field(default_factory=dict, repr=False)
    event_sink: object | None = field(default=None, repr=False)
    state_sink: object | None = field(default=None, repr=False)

    def emit_event(self, event: str, **fields) -> None:
        state_sink = self.state_sink
        if state_sink is not None:
            state_sink({"event": event, **fields})
        sink = self.event_sink
        if sink is not None:
            # A durable journal failure must stop the request before it reaches the network.
            sink({"event": event, **fields})

    def reserve(self) -> int:
        """Reserva atómicamente una emisión HTTP y devuelve su ordinal."""
        with self._lock:
            reason = self._reason
            if self._cancelled.is_set():
                reason = reason or "cancelled"
            elif time.monotonic() >= self.deadline:
                reason = "global_deadline"
                self._reason = reason
                self._cancelled.set()
            elif self._reserved >= self.max_requests:
                reason = "http_request_budget_exhausted"
            if reason:
                self._guardrails += 1
                raise RequestBudgetExceeded(reason)
            self._reserved += 1
            return self._reserved

    def mark_emitted(self, *, deadline_reserve_seconds: float = 0.0) -> int:
        """Marca el handoff al transporte, justo antes de su llamada real."""
        with self._lock:
            if self._cancelled.is_set():
                self._guardrails += 1
                raise RequestBudgetExceeded(self._reason or "cancelled")
            if time.monotonic() >= self.deadline - max(0.0, deadline_reserve_seconds):
                self._guardrails += 1
                if not deadline_reserve_seconds:
                    self._reason = "global_deadline"
                    self._cancelled.set()
                raise RequestBudgetExceeded("final_synthesis_deadline_reserve" if deadline_reserve_seconds
                                             else "global_deadline")
            if self._requests >= self.max_requests:
                self._reason = "http_request_budget_exhausted"
                self._cancelled.set()
                self._guardrails += 1
                raise RequestBudgetExceeded("http_request_budget_exhausted")
            self._requests += 1
            ordinal = self._requests
        self.emit_event("http_request_emitted", request_sequence=ordinal,
                        reservation_id=_ACTIVE_RESOLUTION_RESERVATION.get())
        return ordinal

    @staticmethod
    @contextmanager
    def reservation_scope(reservation_id: str | None):
        token = _ACTIVE_RESOLUTION_RESERVATION.set(reservation_id)
        try:
            yield
        finally:
            _ACTIVE_RESOLUTION_RESERVATION.reset(token)

    @staticmethod
    def _safe_response_metadata(status_code: int, headers=None) -> dict:
        headers = headers or {}
        get = getattr(headers, "get", lambda _key, _default=None: _default)
        result = {"status_code": int(status_code)}
        retry_after = get("retry-after")
        if isinstance(retry_after, str) and len(retry_after) <= 128:
            try:
                seconds = float(retry_after)
            except ValueError:
                try:
                    seconds = (parsedate_to_datetime(retry_after).timestamp() - time.time())
                except (TypeError, ValueError, OverflowError):
                    seconds = -1
            if seconds >= 0:
                result["retry_after_seconds"] = round(min(seconds, 3600.0), 3)
        for header, key in (("x-request-id", "request_id"),
                            ("x-openrouter-request-id", "openrouter_request_id"),
                            ("x-openrouter-provider", "provider_effective"),
                            ("x-openrouter-error", "provider_error_code")):
            value = get(header)
            if isinstance(value, str) and 0 < len(value) <= 160:
                if key == "provider_error_code" and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
                    continue
                result[key] = value
        return result

    def complete(self, status_code: int, request_sequence: int | None = None, response_headers=None) -> None:
        metadata = self._safe_response_metadata(status_code, response_headers)
        with self._lock:
            if 200 <= status_code < 300:
                self._responses_ok += 1
            self._last_response = metadata
        self.emit_event("http_response_completed", request_sequence=request_sequence, **metadata)

    def last_response_metadata(self) -> dict:
        with self._lock:
            return dict(self._last_response)

    def cancel(self, reason: str = "cancelled") -> None:
        with self._lock:
            if not self._reason:
                self._reason = reason
            self._cancelled.set()

    def reject(self, reason: str) -> None:
        with self._lock:
            self._guardrails += 1
            if reason in {"missing_invocation_context", "global_deadline", "http_request_budget_exhausted"}:
                self._reason = self._reason or reason
                self._cancelled.set()

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def cancellation_reason(self) -> str | None:
        with self._lock:
            return self._reason if self._cancelled.is_set() else None

    def snapshot(self) -> dict[str, int | bool | str | None]:
        with self._lock:
            return {"http_requests": self._requests, "reserved_requests": self._reserved,
                    "successful_http_responses": self._responses_ok,
                    "guardrail_events": self._guardrails, "cancelled": self._cancelled.is_set(),
                    "cancel_reason": self._reason}


@dataclass(frozen=True)
class HttpInvocation:
    budget: HttpRequestBudget
    audit: object
    run_id: str
    invocation_id: str
    agent: str
    model: str
    cancellation: threading.Event
    post_send_audit_failed: threading.Event = field(default_factory=threading.Event, compare=False)
    deadline_reserve_seconds: float = 0.0


_ACTIVE_INVOCATION: contextvars.ContextVar[HttpInvocation | None] = contextvars.ContextVar(
    "fraudguard_http_invocation", default=None)


def active_invocation() -> HttpInvocation | None:
    return _ACTIVE_INVOCATION.get()


class invocation_scope:
    def __init__(self, invocation: HttpInvocation):
        self.invocation = invocation
        self._token = None

    def __enter__(self):
        self._token = _ACTIVE_INVOCATION.set(self.invocation)
        return self.invocation

    def __exit__(self, *_exc):
        _ACTIVE_INVOCATION.reset(self._token)


class _BudgetedTransportMixin:
    def __init__(self, inner, budget: HttpRequestBudget, required_provider: dict | None = None,
                 required_max_bytes: int | None = None):
        self.inner = inner
        self.budget = budget
        self.required_provider = required_provider
        self.required_max_bytes = required_max_bytes

    def _enforce_provider(self, request: httpx.Request) -> None:
        """Enforce routing/privacy preferences in the serialized HTTP body.

        Some LangChain/SDK combinations omit the `provider` parameter while binding
        tools. Enforce it at the last application-controlled boundary and fail closed
        for malformed or conflicting request bodies.
        """
        if self.required_provider is None:
            return
        if (request.url.host != "openrouter.ai"
                or request.url.path.rstrip("/").endswith("/chat/completions") is False):
            raise RequestBudgetExceeded("unexpected_llm_endpoint")
        try:
            payload = json.loads(request.read())
        except (ValueError, UnicodeDecodeError) as exc:
            raise RequestBudgetExceeded("invalid_llm_request_json") from exc
        if not isinstance(payload, dict):
            raise RequestBudgetExceeded("invalid_llm_request_json")
        configured = payload.get("provider")
        if configured is not None and not isinstance(configured, dict):
            raise RequestBudgetExceeded("invalid_provider_preferences")
        configured = configured or {}
        for key, value in self.required_provider.items():
            if key in configured and configured[key] != value:
                raise RequestBudgetExceeded("conflicting_provider_preferences")
            configured[key] = value
        payload["provider"] = configured
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if self.required_max_bytes is not None and len(body) > self.required_max_bytes:
            raise RequestBudgetExceeded("input_byte_budget_exhausted")
        request.stream = httpx.ByteStream(body)
        request._content = body
        request.headers["content-length"] = str(len(body))
        self.budget.emit_event("http_request_preflight", model=payload.get("model"),
            serialized_body_bytes=len(body), max_tokens=payload.get("max_tokens"),
            tool_choice=payload.get("tool_choice"), parallel_tool_calls=payload.get("parallel_tool_calls"),
            reasoning_parameter_present="reasoning" in payload,
            provider={key: configured.get(key) for key in
                ("require_parameters", "allow_fallbacks", "data_collection", "zdr", "max_price")})

    def _reserve(self) -> tuple[HttpInvocation, int, int, float]:
        invocation = active_invocation()
        if invocation is None or invocation.budget is not self.budget:
            self.budget.reject("missing_invocation_context")
            raise RequestBudgetExceeded("missing_invocation_context")
        if invocation.cancellation.is_set():
            self.budget.reject("invocation_cancelled")
            raise RequestBudgetExceeded("invocation_cancelled")
        if self.budget.remaining() <= invocation.deadline_reserve_seconds:
            self.budget.reject("final_synthesis_deadline_reserve")
            raise RequestBudgetExceeded("final_synthesis_deadline_reserve")
        sequence = self.budget.reserve()
        # Audit reservation before network I/O. Audit failure is fail-closed.
        try:
            row_id = invocation.audit.begin_http_request(
                invocation.run_id, invocation.invocation_id, invocation.agent,
                invocation.model, sequence,
            )
        except Exception as exc:
            self.budget.cancel("transport_audit_unavailable")
            raise RequestBudgetExceeded("transport_audit_unavailable") from exc
        return invocation, sequence, row_id, time.perf_counter()

    @staticmethod
    def _bound_timeout(request: httpx.Request, remaining: float) -> None:
        """Propaga al httpcore el menor entre el timeout ya configurado y el deadline."""
        if remaining <= 0:
            raise RequestBudgetExceeded("global_deadline")
        existing = request.extensions.get("timeout")
        if not isinstance(existing, dict):
            existing = {k: remaining for k in ("connect", "read", "write", "pool")}
        else:
            existing = {k: remaining if v is None else min(float(v), remaining)
                        for k, v in existing.items()}
        request.extensions["timeout"] = existing

    @staticmethod
    def _finish(invocation, row_id, started, status=None, error_type=None, emitted=True,
                request_sequence=None):
        latency_ms = (time.perf_counter() - started) * 1000
        try:
            invocation.audit.finish_http_request(row_id, status, latency_ms, error_type, emitted=emitted)
            invocation.budget.emit_event("http_request_timing", request_sequence=request_sequence,
                status_code=status, latency_ms=round(latency_ms, 3), error_type=error_type,
                emitted=emitted)
        except Exception as exc:
            log.warning("falló el cierre de auditoría HTTP (%s)", type(exc).__name__)
            if emitted:
                invocation.post_send_audit_failed.set()
                invocation.budget.cancel("post_send_audit_unavailable")


class _MeasuredAsyncByteStream(httpx.AsyncByteStream):
    """Measure complete response-body consumption without retaining its contents."""

    def __init__(self, inner):
        self.inner = inner

    async def __aiter__(self):
        with measure_performance("http_response_body_read_complete"):
            async for chunk in self.inner:
                yield chunk

    async def aclose(self):
        await self.inner.aclose()


class BudgetedSyncTransport(_BudgetedTransportMixin, httpx.BaseTransport):
    def handle_request(self, request: httpx.Request) -> httpx.Response:
        invocation, sequence, row_id, started = self._reserve()
        emitted = False
        http_ordinal = None
        try:
            self._enforce_provider(request)
            remaining = max(0.001, self.budget.remaining() - invocation.deadline_reserve_seconds)
            self._bound_timeout(request, remaining)
            http_ordinal = self.budget.mark_emitted(
                deadline_reserve_seconds=invocation.deadline_reserve_seconds)
            try:
                invocation.audit.mark_http_request_emitted(row_id)
            except Exception as exc:
                self.budget.cancel("transport_audit_unavailable")
                raise RequestBudgetExceeded("transport_audit_unavailable") from exc
            emitted = True
            response = self.inner.handle_request(request)
        except BaseException as exc:
            self._finish(invocation, row_id, started, error_type=type(exc).__name__, emitted=emitted,
                         request_sequence=http_ordinal or sequence)
            try: self.budget.emit_event("http_request_failed", request_sequence=http_ordinal or sequence,
                                        error_type=type(exc).__name__, emitted=emitted)
            except Exception: self.budget.cancel("evidence_journal_unavailable")
            raise
        self.budget.complete(response.status_code, request_sequence=http_ordinal,
                             response_headers=response.headers)
        self._finish(invocation, row_id, started, status=response.status_code, request_sequence=http_ordinal)
        cancel_reason = self.budget.cancellation_reason()
        if invocation.cancellation.is_set() or cancel_reason or self.budget.remaining() <= 0:
            response.close()
            reason = cancel_reason or ("invocation_cancelled" if invocation.cancellation.is_set()
                                       else "global_deadline")
            raise RequestBudgetExceeded(reason)
        return response

    def close(self) -> None:
        self.inner.close()


class BudgetedAsyncTransport(_BudgetedTransportMixin, httpx.AsyncBaseTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        invocation, sequence, row_id, started = self._reserve()
        emitted = False
        http_ordinal = None
        try:
            self._enforce_provider(request)
            remaining = max(0.001, self.budget.remaining() - invocation.deadline_reserve_seconds)
            self._bound_timeout(request, remaining)
            http_ordinal = self.budget.mark_emitted(
                deadline_reserve_seconds=invocation.deadline_reserve_seconds)
            try:
                invocation.audit.mark_http_request_emitted(row_id)
            except Exception as exc:
                self.budget.cancel("transport_audit_unavailable")
                raise RequestBudgetExceeded("transport_audit_unavailable") from exc
            emitted = True
            with measure_performance("http_transport_to_response_headers"):
                response = await self.inner.handle_async_request(request)
        except BaseException as exc:
            self._finish(invocation, row_id, started, error_type=type(exc).__name__, emitted=emitted,
                         request_sequence=http_ordinal or sequence)
            try: self.budget.emit_event("http_request_failed", request_sequence=http_ordinal or sequence,
                                        error_type=type(exc).__name__, emitted=emitted)
            except Exception: self.budget.cancel("evidence_journal_unavailable")
            raise
        self.budget.complete(response.status_code, request_sequence=http_ordinal,
                             response_headers=response.headers)
        response.stream = _MeasuredAsyncByteStream(response.stream)
        self._finish(invocation, row_id, started, status=response.status_code, request_sequence=http_ordinal)
        cancel_reason = self.budget.cancellation_reason()
        if invocation.cancellation.is_set() or cancel_reason or self.budget.remaining() <= 0:
            await response.aclose()
            reason = cancel_reason or ("invocation_cancelled" if invocation.cancellation.is_set()
                                       else "global_deadline")
            raise RequestBudgetExceeded(reason)
        return response

    async def aclose(self) -> None:
        await self.inner.aclose()


def _assert_transport_does_not_retry(inner) -> None:
    """Fail closed if a future SDK/httpx version swaps in an opaque retrying transport."""
    if isinstance(inner, (httpx.HTTPTransport, httpx.AsyncHTTPTransport)):
        pool = getattr(inner, "_pool", None)
        retries = getattr(pool, "_retries", None)
        if retries != 0:
            raise RuntimeError("HTTPX transport no demuestra retries=0; inferencia bloqueada")
        return
    if isinstance(inner, httpx.MockTransport):
        return
    if getattr(inner, "_fraudguard_no_retry", False):
        return
    raise RuntimeError(f"Transporte HTTP no auditado ({type(inner).__name__}); inferencia bloqueada")


def install_hard_budget(router_client, budget: HttpRequestBudget, *, sync_transport=None,
                        async_transport=None, required_provider: dict | None = None,
                        required_max_bytes: int | None = None) -> None:
    """Wrap both generated SDK clients and explicitly disable SDK/HTTP redirects/retries."""
    from openrouter.utils import BackoffStrategy, RetryConfig

    sdk = router_client.sdk_configuration
    sdk.retry_config = RetryConfig(
        strategy="none", backoff=BackoffStrategy(0, 0, 1, 0), retry_connection_errors=False,
        status_codes_override=[],
    )
    for client, wrapper_type, replacement in ((sdk.client, BudgetedSyncTransport, sync_transport),
                                               (sdk.async_client, BudgetedAsyncTransport, async_transport)):
        if client is None:
            continue
        if not getattr(client, "_fraudguard_budgeted", False):
            inner = replacement if replacement is not None else client._transport
            _assert_transport_does_not_retry(inner)
            if replacement is not None and isinstance(client, httpx.Client):
                client._transport.close()
            client._transport = wrapper_type(inner, budget, required_provider=required_provider,
                                              required_max_bytes=required_max_bytes)
            wrapped_mounts = {}
            for pattern, transport in client._mounts.items():
                _assert_transport_does_not_retry(transport)
                wrapped_mounts[pattern] = wrapper_type(transport, budget,
                    required_provider=required_provider, required_max_bytes=required_max_bytes)
            client._mounts = wrapped_mounts
            client._fraudguard_budgeted = True
        client.follow_redirects = False


def make_invocation(budget: HttpRequestBudget, audit: object, run_id: str,
                    invocation_id: str, agent: str, model: str, *,
                    deadline_reserve_seconds: float = 0.0) -> HttpInvocation:
    return HttpInvocation(budget, audit, run_id, invocation_id, agent, model, threading.Event(),
                          deadline_reserve_seconds=deadline_reserve_seconds)
