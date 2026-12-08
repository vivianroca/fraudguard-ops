"""Cliente LLM: LangChain + OpenRouter con salida estructurada, reintentos y modelo de respaldo.

El LLM sólo se usa para razonamiento contextual (Agente 3, zona gris) y síntesis del informe
(Agente 4). Cualquier error, límite de ritmo o salida inválida devuelve ``None`` y el agente aplica
su ruta determinista / escalamiento humano. Nunca se le pide al LLM calcular métricas.

Cada intento (modelo, latencia, tokens, costo, error) queda en la tabla ``llamadas_llm``. MLflow
recibe solo spans explícitos con metadatos allowlist; no se activa autolog de prompts/respuestas.
"""
from __future__ import annotations

import contextvars
import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as TiempoAgotado
from typing import Any, Callable, Optional, TypeVar

from pydantic import BaseModel

from fraudguard import config
from fraudguard.audit import AuditLog, now
from fraudguard.transport import (HttpRequestBudget, RequestBudgetExceeded, active_invocation,
                                 install_hard_budget, invocation_scope, make_invocation)
from fraudguard.investigator_performance import measure as measure_performance

T = TypeVar("T", bound=BaseModel)

# (modelo, esquema, max_tokens) -> objeto con .invoke(mensajes) que devuelve
# {"raw": AIMessage, "parsed": esquema | None, "parsing_error": ...}
FabricaCadena = Callable[[str, type, int], object]

_HILOS_LLM = ThreadPoolExecutor(max_workers=32, thread_name_prefix="llm")
log = logging.getLogger(__name__)


class PostInferenceAuditFailure(RuntimeError):
    """La solicitud ya salió, pero su auditoría posterior quedó incompleta."""


def fabrica_openrouter(modelo: str, schema: type, max_tokens: int):
    from langchain_openrouter import ChatOpenRouter  # import diferido: las pruebas no lo necesitan

    reasoning = config.reasoning_params(modelo)
    llm = ChatOpenRouter(
        model=modelo,
        openrouter_api_key=config.OPENROUTER_API_KEY,
        temperature=0,
        max_tokens=max_tokens,
        reasoning=reasoning,
        # langchain-openrouter 0.3 pasa request_timeout al SDK en milisegundos (ver Lab 3).
        request_timeout=int(config.LLM_TIMEOUT_S * 1000),
        max_retries=0,
        app_title="FraudGuard Ops",
        openrouter_provider={
            "require_parameters": True,
            "allow_fallbacks": False,
            "data_collection": "deny",
            "zdr": True,
            "max_price": {"prompt": config.OPENROUTER_MAX_PROMPT_PRICE,
                          "completion": config.OPENROUTER_MAX_COMPLETION_PRICE},
        },
        default_headers={"X-OpenRouter-Metadata": "enabled"},
    )
    invocation = active_invocation()
    if invocation is None:
        raise RuntimeError("OpenRouter requiere una invocación con presupuesto HTTP activo")
    install_hard_budget(llm.client, invocation.budget)
    return llm.with_structured_output(schema, method=config.metodo_salida_estructurada(modelo), include_raw=True)


def invocar_herramientas_openrouter(modelo: str, tools: list[dict], mensajes: list[tuple[str, str]],
                                    budget: HttpRequestBudget, audit: object, run_id: str,
                                    invocation_id: str, max_tokens: int):
    """Invoca tool calling del Investigator con los mismos límites de transporte y privacidad.

    La función se mantiene aquí para que ``llm.py`` siga siendo el único módulo que llama modelos.
    Devuelve solo AIMessage en memoria; nunca persiste prompt, respuesta ni razonamiento.
    """
    from langchain_openrouter import ChatOpenRouter

    model_client = ChatOpenRouter(
        model=modelo, openrouter_api_key=config.OPENROUTER_API_KEY, temperature=0,
        max_tokens=max_tokens, request_timeout=min(30_000, max(1_000, int(budget.remaining() * 1000))),
        max_retries=0, app_title="FraudGuard Investigator",
        openrouter_provider={"require_parameters": True, "allow_fallbacks": False,
            "data_collection": "deny", "zdr": True,
            "max_price": {"prompt": config.OPENROUTER_MAX_PROMPT_PRICE,
                          "completion": config.OPENROUTER_MAX_COMPLETION_PRICE}},
    )
    install_hard_budget(model_client.client, budget)
    bound = model_client.bind_tools(tools, tool_choice="auto", strict=True, parallel_tool_calls=False)
    invocation = make_invocation(budget, audit, run_id, invocation_id, "investigator", modelo)
    with invocation_scope(invocation):
        return bound.invoke(mensajes)


async def invocar_herramientas_openrouter_async(modelo: str, tools: list[dict],
                                                mensajes: list[Any],
                                                budget: HttpRequestBudget, audit: object,
                                                run_id: str, invocation_id: str,
                                                max_tokens: int, *, async_transport=None):
    """Async adapter accepts LangChain BaseMessages to preserve provider tool-call history.

    Cancellation propagates to HTTPX, and transport-level privacy/budget checks remain active.
    """
    from langchain_openrouter import ChatOpenRouter

    provider_preferences = {"require_parameters": True, "allow_fallbacks": False,
        "data_collection": "deny", "zdr": True,
        "max_price": {"prompt": config.OPENROUTER_MAX_PROMPT_PRICE,
                      "completion": config.OPENROUTER_MAX_COMPLETION_PRICE}}
    model_client = ChatOpenRouter(
        model=modelo, openrouter_api_key=config.OPENROUTER_API_KEY, temperature=0,
        max_tokens=max_tokens, request_timeout=min(30_000, max(1_000, int(budget.remaining() * 1000))),
        max_retries=0, app_title="FraudGuard Investigator",
        # OpenRouter catalog metadata does not list `medium` for the current
        # Investigator model. Leave the provider default untouched; do not reuse
        # the operational-agent reasoning setting here.
        reasoning=None,
        openrouter_provider=provider_preferences,
    )
    install_hard_budget(model_client.client, budget, async_transport=async_transport,
                        required_provider=provider_preferences,
                        required_max_bytes=config.INVESTIGATOR_MAX_INPUT_BYTES_UTF8)
    bound = model_client.bind_tools(tools, tool_choice="auto", strict=True,
                                    parallel_tool_calls=False).bind(provider=provider_preferences)
    invocation = make_invocation(budget, audit, run_id, invocation_id, "investigator", modelo)
    with invocation_scope(invocation):
        # Bind provider preferences onto the tool-call Runnable so they remain in the actual HTTP body.
        with measure_performance("llm_sdk_invoke_body_read_and_parse"):
            return await bound.ainvoke(mensajes)


class LLMClient:
    def __init__(self, audit: AuditLog, run_id: str, enabled: Optional[bool] = None,
                 modelo: Optional[str] = None, modelo_respaldo: Optional[str] = None,
                 fabrica: Optional[FabricaCadena] = None):
        self.audit = audit
        self.run_id = run_id
        self.model = modelo or config.LLM_MODEL
        respaldo = config.LLM_MODELO_RESPALDO if modelo_respaldo is None else modelo_respaldo
        self.modelos = [self.model] + ([respaldo] if respaldo and respaldo != self.model else [])
        self.enabled = config.llm_enabled() if enabled is None else enabled
        self.fabrica = fabrica or fabrica_openrouter
        self.limite_duro_s = config.LLM_TIMEOUT_S + 5
        self._cadenas: dict[tuple, object] = {}
        self._budget_lock = threading.Lock()
        self._calls_reserved = 0
        self._deadline = time.monotonic() + config.LLM_TOTAL_TIMEOUT_S
        self.http_budget = HttpRequestBudget(config.LLM_MAX_HTTP_REQUESTS_PER_RUN, self._deadline)
        self._logical_invocations = 0

    def _cadena(self, modelo: str, schema: type, max_tokens: int):
        clave = (modelo, schema, max_tokens)
        if clave not in self._cadenas:
            self._cadenas[clave] = self.fabrica(modelo, schema, max_tokens)
        return self._cadenas[clave]

    def parse(self, agente: str, system: str, user: str, schema: type[T], max_tokens: int = 8000,
              validador: Optional[Callable[[T], bool]] = None) -> Optional[T]:
        """Modelo principal con reintentos; si se agota, un intento con el modelo de respaldo."""
        if not self.enabled:
            return None
        prompt_bytes = len(system.encode("utf-8")) + len(user.encode("utf-8"))
        if prompt_bytes > config.LLM_MAX_INPUT_BYTES_UTF8:
            self.record_guardrail(agente, "input_size_limit")
            return None
        max_tokens = max(1, min(int(max_tokens), config.LLM_MAX_OUTPUT_TOKENS))
        mensajes = [("system", system), ("human", user)]
        invocation_id = uuid.uuid4().hex[:32]
        with self._budget_lock:
            self._logical_invocations += 1
        for i, modelo in enumerate(self.modelos):
            intentos = 1 + max(0, config.LLM_MAX_RETRIES) if i == 0 else 1
            for n in range(1, intentos + 1):
                inicio, t0 = now(), time.perf_counter()
                etiqueta = f"[{'respaldo' if i else 'principal'} intento {n}/{intentos}]"
                invocation = make_invocation(self.http_budget, self.audit, self.run_id,
                                             invocation_id, agente, modelo)
                try:
                    with invocation_scope(invocation):
                        cadena = self._cadena(modelo, schema, max_tokens)
                        motivo = self._reservar_llamada()
                        if motivo:
                            self._registrar_bloqueo(agente, modelo, motivo, invocation_id)
                            return None
                        r = self._invocar(cadena, mensajes, invocation)
                except RequestBudgetExceeded as e:
                    self._log(agente, modelo, inicio, t0, error=f"guardrail:{e.reason} {etiqueta}",
                              invocacion_id=invocation_id)
                    self._registrar_bloqueo(agente, modelo, e.reason, invocation_id)
                    return None
                except PostInferenceAuditFailure:
                    self._registrar_bloqueo(agente, modelo, "post_send_audit_unavailable", invocation_id)
                    return None
                except Exception as e:  # red, timeout, proveedor, límite de ritmo, credenciales
                    if not self._log(agente, modelo, inicio, t0,
                                     error=f"{type(e).__name__}: {str(e)[:300]} {etiqueta}",
                                     invocacion_id=invocation_id):
                        return None
                    if _es_limite(e):
                        break  # reintentar el mismo modelo no sirve: pasar al respaldo
                    if n < intentos:
                        time.sleep(min(2 ** (n - 1), 4))
                    continue
                uso = _uso(r.get("raw"))
                parsed = r.get("parsed")
                try:
                    if not isinstance(parsed, schema):
                        raise TypeError("respuesta no coincide con el esquema")
                    parsed = schema.model_validate(parsed.model_dump())
                except Exception as e:  # salida del proveedor no confiable
                    audit_ok = self._log_uso(agente, modelo, inicio, t0, uso, "invalida", False, None,
                                             f"respuesta estructurada inválida ({type(e).__name__}) {etiqueta}",
                                             invocation_id)
                    _salida_span(self.run_id, agente, modelo, n, uso, False, None,
                                 (time.perf_counter() - t0) * 1000)
                    if not audit_ok:
                        self._registrar_bloqueo(agente, modelo, "post_inference_audit_unavailable", invocation_id)
                        return None
                    break
                if parsed is not None:
                    evidencia_valida = None
                    if validador is not None:
                        try:
                            evidencia_valida = bool(validador(parsed))
                        except Exception:
                            evidencia_valida = False
                    if evidencia_valida is False:
                        audit_ok = self._log_uso(agente, modelo, inicio, t0, uso, "evidence_invalid", True, False,
                                                 f"referencias de evidencia inválidas {etiqueta}", invocation_id)
                        _salida_span(self.run_id, agente, modelo, n, uso, True, False,
                                     (time.perf_counter() - t0) * 1000)
                        if not audit_ok:
                            self._registrar_bloqueo(agente, modelo, "post_inference_audit_unavailable", invocation_id)
                            return None
                        break
                    audit_ok = self._log_uso(agente, modelo, inicio, t0, uso, "ok", True, evidencia_valida,
                                             None if (i == 0 and n == 1) else f"ok {etiqueta}", invocation_id)
                    _salida_span(self.run_id, agente, modelo, n, uso, True, evidencia_valida,
                                 (time.perf_counter() - t0) * 1000)
                    if not audit_ok:
                        self._registrar_bloqueo(agente, modelo, "post_inference_audit_unavailable", invocation_id)
                        return None
                    return parsed
                audit_ok = self._log_uso(agente, modelo, inicio, t0, uso, "invalida", False, None,
                                         f"salida inválida: {str(r.get('parsing_error'))[:300]} {etiqueta}",
                                         invocation_id)
                _salida_span(self.run_id, agente, modelo, n, uso, False, None,
                             (time.perf_counter() - t0) * 1000)
                if not audit_ok:
                    self._registrar_bloqueo(agente, modelo, "post_inference_audit_unavailable", invocation_id)
                    return None
        return None

    def _reservar_llamada(self) -> str | None:
        with self._budget_lock:
            if time.monotonic() >= self._deadline:
                return "total_timeout"
            if self._calls_reserved >= config.LLM_MAX_CALLS_PER_RUN:
                return "call_budget_exhausted"
            self._calls_reserved += 1
            return None

    def record_guardrail(self, agente: str, motivo: str) -> None:
        self._registrar_bloqueo(agente, self.model, motivo)

    def _registrar_bloqueo(self, agente: str, modelo: str, motivo: str,
                           invocacion_id: Optional[str] = None) -> None:
        try:
            self.audit.log_llm(self.run_id, agente, modelo, now(), 0.0, stop_reason=f"guardrail:{motivo}",
                               error=f"guardrail:{motivo}", invocacion_id=invocacion_id)
        except Exception as exc:
            log.warning("falló auditoría posterior del guardrail (%s)", type(exc).__name__)
        try:
            from fraudguard import observabilidad
            observabilidad.registrar_llm(self.run_id, agente, modelo, 0,
                                         {"guardrail": motivo, "latencia_ms": 0})
        except Exception as exc:
            log.debug("falló observabilidad del guardrail (%s)", type(exc).__name__)

    def _invocar(self, cadena, mensajes, invocation):
        """invoke con límite de tiempo duro (el timeout del SDK no corta una conexión que el
        proveedor deja abierta, lección del Lab 3). Copia el contexto para que las trazas de
        MLflow queden anidadas bajo el span del corte."""
        ctx = contextvars.copy_context()
        futuro = _HILOS_LLM.submit(ctx.run, cadena.invoke, mensajes)
        try:
            restante = self._deadline - time.monotonic()
            if restante <= 0:
                self.http_budget.cancel("global_deadline")
                raise TiempoAgotado()
            result = futuro.result(timeout=min(self.limite_duro_s, restante))
            if invocation.post_send_audit_failed.is_set():
                self.http_budget.cancel("post_send_audit_unavailable")
                raise PostInferenceAuditFailure("auditoría HTTP posterior incompleta")
            if invocation.cancellation.is_set() or time.monotonic() >= self._deadline:
                self.http_budget.cancel("global_deadline" if time.monotonic() >= self._deadline else "cancelled")
                raise RequestBudgetExceeded(self.http_budget.snapshot()["cancel_reason"] or "cancelled")
            return result
        except TiempoAgotado:
            invocation.cancellation.set()
            futuro.cancel()
            if time.monotonic() >= self._deadline:
                self.http_budget.cancel("global_deadline")
            raise TimeoutError(f"sin respuesta del modelo en {self.limite_duro_s:.0f} s") from None

    def _log(self, agente, modelo, inicio, t0, in_tok=None, out_tok=None, stop=None, costo=None, error=None,
             invocacion_id=None):
        try:
            self.audit.log_llm(self.run_id, agente, modelo, inicio, (time.perf_counter() - t0) * 1000,
                               in_tok, out_tok, stop, error, costo, invocacion_id=invocacion_id)
            return True
        except Exception as exc:
            log.warning("falló auditoría de intento LLM (%s)", type(exc).__name__)
            return False

    def _log_uso(self, agente, modelo, inicio, t0, uso, stop, estructural, evidencia, error=None,
                 invocacion_id=None):
        try:
            self.audit.log_llm(
                self.run_id, agente, modelo, inicio, (time.perf_counter() - t0) * 1000,
                uso["input_tokens"], uso["output_tokens"], stop, error, uso["cost"],
                proveedor=uso["provider"], modelo_usado=uso["model_used"],
                reasoning_tokens=uso["reasoning_tokens"], validez_estructural=estructural,
                validez_evidencia=evidencia, request_id=uso["request_id"],
                costo_estimado_usd=_costo_estimado(uso["input_tokens"], uso["output_tokens"]),
                invocacion_id=invocacion_id,
            )
            return True
        except Exception as exc:
            log.warning("falló auditoría de uso LLM (%s)", type(exc).__name__)
            return False

    def telemetry_snapshot(self) -> dict:
        with self._budget_lock:
            logical_invocations = self._logical_invocations
            logical_attempts = self._calls_reserved
        return {"logical_invocations": logical_invocations, "logical_model_attempts": logical_attempts,
                **self.http_budget.snapshot()}


def _es_limite(e: Exception) -> bool:
    t = str(e).lower()
    return "rate limit" in t or "429" in t or "credits" in t or "402" in t


def _uso(raw) -> dict:
    if raw is None:
        return {"input_tokens": None, "output_tokens": None, "reasoning_tokens": None, "cost": None,
                "provider": None, "model_used": None, "request_id": None}
    um = getattr(raw, "usage_metadata", None) or {}
    meta = getattr(raw, "response_metadata", None) or {}
    extra = getattr(raw, "additional_kwargs", None) or {}
    usage = meta.get("token_usage") or meta.get("usage") or {}
    output_details = um.get("output_token_details") or {}
    completion_details = usage.get("completion_tokens_details") or usage.get("output_tokens_details") or {}
    costo = None
    for fuente in (meta.get("token_usage") or {}, meta.get("usage") or {}, meta):
        if isinstance(fuente, dict) and fuente.get("cost") is not None:
            costo = float(fuente["cost"])
            break
    router_meta = meta.get("openrouter_metadata") or extra.get("openrouter_metadata") or {}
    reasoning = (output_details.get("reasoning") or output_details.get("reasoning_tokens")
                 or completion_details.get("reasoning_tokens") or usage.get("reasoning_tokens"))
    return {
        "input_tokens": um.get("input_tokens", usage.get("prompt_tokens", usage.get("input_tokens"))),
        "output_tokens": um.get("output_tokens", usage.get("completion_tokens", usage.get("output_tokens"))),
        "reasoning_tokens": reasoning,
        "cost": costo,
        "provider": (meta.get("provider") or meta.get("provider_name") or router_meta.get("provider")
                     or router_meta.get("provider_name")),
        "model_used": (meta.get("model_name") or meta.get("model") or router_meta.get("model")
                       or router_meta.get("model_name")),
        "request_id": meta.get("id") or getattr(raw, "id", None),
    }


def _salida_span(run_id, agente, modelo, intento, uso, estructural, evidencia, latencia_ms):
    try:
        from fraudguard import observabilidad
        observabilidad.registrar_llm(run_id, agente, modelo, intento, {
            "modelo_usado": uso["model_used"], "proveedor": uso["provider"],
            "input_tokens": uso["input_tokens"], "output_tokens": uso["output_tokens"],
            "reasoning_tokens": uso["reasoning_tokens"], "costo_usd": uso["cost"],
            "costo_estimado_usd": _costo_estimado(uso["input_tokens"], uso["output_tokens"]),
            "latencia_ms": latencia_ms,
            "validez_estructural": estructural, "validez_evidencia": evidencia,
            "request_id": uso["request_id"],
        })
    except Exception as exc:
        log.debug("falló span de observabilidad LLM (%s)", type(exc).__name__)


def _costo_estimado(input_tokens, output_tokens):
    if input_tokens is None or output_tokens is None:
        return None
    return round((input_tokens * config.OPENROUTER_MAX_PROMPT_PRICE
                  + output_tokens * config.OPENROUTER_MAX_COMPLETION_PRICE) / 1_000_000, 10)
