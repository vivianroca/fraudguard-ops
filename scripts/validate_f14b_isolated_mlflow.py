#!/usr/bin/env python3
"""Check allowlisted Investigator spans against a disposable, isolated MLflow server."""
from __future__ import annotations

from fraudguard import config, observabilidad


def main() -> None:
    config.MLFLOW_TRACKING_URI = "http://mlflow-f14b:5000"
    config.MLFLOW_EXPERIMENTO = "f14b-isolated-preflight"
    observabilidad._estado.update(configurado=False, ultimo=False, ping=(0.0, False, ""))
    observabilidad.verificar()
    if not observabilidad.activo():
        raise RuntimeError("isolated_mlflow_unavailable")
    with observabilidad.span("investigator_mcp_tool", True, investigation_id="synthetic-run-01",
            herramienta="get_shared_entities", case_ref="CASE-0001",
            prompt="SYNTHETIC-NOT-TO-BE-STORED", credential="SYNTHETIC-NOT-TO-BE-STORED") as span:
        observabilidad.salidas(span, tool_status="AVAILABLE", evidence_ref_count=1,
            raw_result="SYNTHETIC-NOT-TO-BE-STORED")
    import mlflow
    flush = getattr(mlflow, "flush_trace_async_logging", None)
    if flush:
        flush()
    experiment = mlflow.get_experiment_by_name(config.MLFLOW_EXPERIMENTO)
    traces = mlflow.search_traces(experiment_ids=[experiment.experiment_id])
    if traces.empty:
        raise AssertionError("no_sanitized_trace_persisted")
    serialized = traces.to_json(orient="records")
    if "SYNTHETIC-NOT-TO-BE-STORED" in serialized:
        raise AssertionError("sensitive_fixture_marker_found_in_trace")
    print({"server_version": mlflow.__version__, "experiment_created": True,
        "traces_persisted": len(traces), "sanitized_allowlist": True,
        "prompt_or_raw_tool_result_stored": False})


if __name__ == "__main__":
    main()
