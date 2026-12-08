from __future__ import annotations

import os

import pytest

pytestmark = pytest.mark.skipif(os.getenv("FRAUDGUARD_RESOLUTION_MLFLOW_TEST") != "1",
    reason="requires the isolated F16-J2 MLflow service")


def test_resolution_trace_is_exported_to_the_configured_isolated_mlflow():
    from fraudguard import config, observabilidad
    assert config.MLFLOW_TRACKING_URI == "http://mlflow:5000"
    observabilidad.verificar()
    assert observabilidad.activo()
    marker = "resolution-j2-mlflow-smoke"
    with observabilidad.span("fraud_resolution_j2_validation", True,
            agente="fraud_resolution", resolution_run_id=marker, n_casos=1) as span:
        observabilidad.salidas(span, estado="COMPLETED", n_casos=1)
    import mlflow
    experiment = mlflow.get_experiment_by_name(config.MLFLOW_EXPERIMENTO)
    assert experiment is not None
    mlflow.flush_trace_async_logging()
    traces = mlflow.search_traces(locations=[experiment.experiment_id], max_results=20, flush=True)
    assert not traces.empty
    assert "fraud_resolution_j2_validation" in str(traces.to_dict(orient="records"))
