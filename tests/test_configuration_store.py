from sqlalchemy import create_engine, select, func
from sqlalchemy import update
import os
from pathlib import Path
import subprocess
import sys

from fraudguard.configuration_store import (
    ConfigurationConflict, active_configuration, apply_changes, configuration_versions,
    create_schema, ensure_bootstrap, environment_defaults, merge_changes, validate_payload,
    controls_catalog, numeric_constraints_catalog,
)


def _engine():
    engine = create_engine("sqlite://")
    create_schema(engine)
    ensure_bootstrap(engine)
    return engine


def test_configuration_apply_is_versioned_optimistic_and_append_only():
    engine = _engine()
    try:
        before = active_configuration(engine)
        changed = apply_changes(engine, expected_version_id=before["version_id"],
            changes={"resolution.max_cases_per_batch": max(1, before["payload"]["resolution"]["max_cases_per_batch"] - 1)},
            actor_ref="admin-test", reason="Focused configuration persistence test")
        after = active_configuration(engine)
        assert after["version_id"] == changed["version_id"]
        assert after["generation"] == before["generation"] + 1
        assert after["payload"]["resolution"]["max_cases_per_batch"] == changed["payload"]["resolution"]["max_cases_per_batch"]
        with engine.connect() as conn:
            assert conn.execute(select(func.count()).select_from(configuration_versions)).scalar_one() == 2
        try:
            apply_changes(engine, expected_version_id=before["version_id"], changes={
                "resolution.max_cases_per_batch": before["payload"]["resolution"]["max_cases_per_batch"]},
                actor_ref="admin-test", reason="Stale update should fail")
        except ConfigurationConflict:
            pass
        else:
            raise AssertionError("stale configuration version was accepted")
        try:
            apply_changes(engine, expected_version_id=after["version_id"], changes={
                "resolution.max_cases_per_batch": after["payload"]["resolution"]["max_cases_per_batch"]},
                actor_ref="admin-test", reason="Credential token=synthetic-private-secret")
        except ValueError as exc:
            assert str(exc) == "configuration_change_reason_contains_sensitive_value"
        else:
            raise AssertionError("sensitive change reason was persisted")
        rolled_back = apply_changes(engine, expected_version_id=after["version_id"], changes={},
            actor_ref="admin-test", reason="Rollback creates an auditable version",
            rollback_payload=before["payload"])
        restored = active_configuration(engine)
        assert restored["payload"] == before["payload"]
        assert restored["version_id"] == rolled_back["version_id"]
        assert restored["version_id"] != before["version_id"]
        with engine.connect() as conn:
            assert conn.execute(select(func.count()).select_from(configuration_versions)).scalar_one() == 3
    finally:
        engine.dispose()


def test_custom_thresholds_are_validated_and_unknown_fields_rejected():
    engine = _engine()
    try:
        current = active_configuration(engine)
        draft = merge_changes(current["payload"], {
            "policy.default_profile": "CUSTOM",
            "policy.custom_thresholds.model_score_ceiling": 0.19,
        })
        clean = validate_payload(draft)
        assert clean["policy"]["custom_thresholds"]["model_score_ceiling"] == 0.19
        try:
            merge_changes(current["payload"], {"resolution.arbitrary_runtime_setting": True})
        except ValueError as exc:
            assert str(exc) == "configuration_parameter_unknown"
        else:
            raise AssertionError("unknown configuration field was accepted")
    finally:
        engine.dispose()


def test_resolution_output_token_ceiling_and_numeric_metadata_are_explicit():
    engine = _engine()
    try:
        active = active_configuration(engine)
        resolution = next(item for item in controls_catalog(active["payload"])
            if item["parameter_name"] == "resolution.max_output_tokens")
        assert resolution["minimum"] == 128
        assert resolution["maximum"] == 16000
        assert resolution["default_value"] == 16000
        assert resolution["current_value"] == 16000
        constraints = numeric_constraints_catalog()
        assert constraints["resolution.max_output_tokens"] == {"minimum": 128, "maximum": 16000}
        accepted = merge_changes(active["payload"], {"resolution.max_output_tokens": 16000})
        assert validate_payload(accepted)["resolution"]["max_output_tokens"] == 16000
        invalid = merge_changes(active["payload"], {"resolution.max_output_tokens": 16001})
        try:
            validate_payload(invalid)
        except ValueError as exc:
            assert str(exc) == "configuration_value_out_of_range"
        else:
            raise AssertionError("Resolution accepted output_tokens above its hard maximum")
        assert active_configuration(engine)["payload"]["resolution"]["max_output_tokens"] == 16000
    finally:
        engine.dispose()


def test_new_runtime_snapshot_reaches_investigator_and_resolution_consumers():
    from fraudguard import runtime_configuration
    from fraudguard.investigator import Investigator, OpenRouterToolPlanner
    from fraudguard.resolution_agent import ResolutionBudget

    defaults = environment_defaults()
    payload = validate_payload({
        **defaults,
        "models": {"investigator": "test/investigator-model", "resolution": "test/resolution-model"},
        "investigator": {**defaults["investigator"], "max_input_bytes": 32000},
        "resolution": {**defaults["resolution"], "max_logical_calls": 8},
    })
    with runtime_configuration.use(payload, "a" * 32):
        planner = OpenRouterToolPlanner()
        investigator = Investigator(planner=planner)
        resolution = ResolutionBudget.create()
        assert planner.model == "test/investigator-model"
        assert investigator.max_input_bytes == 32000
        assert resolution.max_logical == 8
        assert resolution.max_input_bytes == payload["resolution"]["max_input_bytes"]


def test_resolution_selection_controls_are_independent_and_validated():
    payload = environment_defaults()
    assert payload["resolution"]["generative_selection_mode"] == "LIMITED"
    assert payload["resolution"]["max_selected_cases"] == 30
    assert payload["resolution"]["max_cases_per_batch"] == 6
    payload["resolution"].update({"generative_selection_mode": "ALL_ELIGIBLE",
        "max_selected_cases": 200, "max_cases_per_batch": 6})
    clean = validate_payload(payload)
    assert clean["resolution"]["generative_selection_mode"] == "ALL_ELIGIBLE"
    assert clean["resolution"]["max_selected_cases"] == 200
    assert clean["resolution"]["max_cases_per_batch"] == 6
    payload["resolution"]["generative_selection_mode"] = "ALL_CASES"
    try:
        validate_payload(payload)
    except ValueError as exc:
        assert str(exc) == "resolution_generative_selection_mode_invalid"
    else:
        raise AssertionError("ALL_CASES must not bypass selective escalation policy")


def test_resolution_multibatch_admin_ceilings_and_rejections_are_consistent():
    from pydantic import ValidationError
    from fraudguard.schemas import ResolutionAdministrativeLimits

    engine = _engine()
    try:
        before = active_configuration(engine)
        original = before["payload"]
        expected_limits = {
            "resolution.max_logical_calls": (2, 200),
            "resolution.max_http_requests": (2, 200),
            "resolution.max_tool_calls": (1, 300),
            "resolution.max_iterations": (1, 200),
            "resolution.deadline_seconds": (10, 3600),
            "resolution.max_cost_usd": (0.001, 1.0),
        }
        constraints = numeric_constraints_catalog()
        for path, (minimum, maximum) in expected_limits.items():
            assert constraints[path] == {"minimum": minimum, "maximum": maximum}

        maximum_values = {
            "resolution.max_logical_calls": 200,
            "resolution.max_http_requests": 200,
            "resolution.max_tool_calls": 300,
            "resolution.max_iterations": 200,
            "resolution.deadline_seconds": 3600,
            "resolution.max_cost_usd": 1.0,
        }
        accepted_payload = merge_changes(original, maximum_values)
        validated = validate_payload(accepted_payload)
        typed_limits = ResolutionAdministrativeLimits.model_validate({
            key.split(".", 1)[1]: value for key, value in maximum_values.items()
        })
        assert typed_limits.max_http_requests == 200
        schema_properties = ResolutionAdministrativeLimits.model_json_schema()["properties"]
        for key, (_, maximum) in expected_limits.items():
            field_name = key.split(".", 1)[1]
            schema_maximum = schema_properties[field_name].get("maximum", schema_properties[field_name].get("le"))
            if field_name == "max_cost_usd":
                assert schema_maximum == 1.0
            else:
                assert schema_maximum == maximum
            invalid_value = maximum + (0.000001 if field_name == "max_cost_usd" else 1)
            try:
                ResolutionAdministrativeLimits.model_validate({
                    name: maximum_values[f"resolution.{name}"]
                    for name in ResolutionAdministrativeLimits.model_fields
                } | {field_name: invalid_value})
            except ValidationError:
                pass
            else:
                raise AssertionError(f"typed Resolution limits accepted {field_name} above maximum")
        for path, value in maximum_values.items():
            section, field = path.split(".")
            assert validated[section][field] == value

        for path, (_, maximum) in expected_limits.items():
            above_maximum = maximum + (0.000001 if path.endswith("max_cost_usd") else 1)
            try:
                validate_payload(merge_changes(original, {path: above_maximum}))
            except ValueError as exc:
                assert str(exc) == "configuration_value_out_of_range"
            else:
                raise AssertionError(f"{path} accepted a value above its administrative ceiling")

        # The requested limit changes do not alter token/context or provider price ceilings.
        for path in ("max_output_tokens", "max_input_bytes", "max_mcp_context_bytes"):
            assert validated["resolution"][path] == original["resolution"][path]
        assert validated["prices"] == original["prices"]
        assert original["resolution"]["max_cost_usd"] == 0.20
        assert original["resolution"]["deadline_seconds"] == 900

        applied = apply_changes(engine, expected_version_id=before["version_id"],
            changes=maximum_values, actor_ref="admin-test", reason="Test new Resolution ceilings")
        effective = active_configuration(engine)
        assert effective["version_id"] == applied["version_id"]
        assert effective["payload"]["resolution"]["max_cost_usd"] == 1.0
        assert effective["payload"]["resolution"]["deadline_seconds"] == 3600
        rolled_back = apply_changes(engine, expected_version_id=effective["version_id"], changes={},
            actor_ref="admin-test", reason="Restore isolated configuration fixture",
            rollback_payload=original)
        assert active_configuration(engine)["version_id"] == rolled_back["version_id"]
        assert active_configuration(engine)["payload"] == original
    finally:
        engine.dispose()


def test_resolution_process_environment_accepts_administrative_maxima():
    source_root = str(Path(__file__).resolve().parents[1] / "src")
    environment = os.environ.copy()
    environment["PYTHONPATH"] = source_root
    environment.update({
        "FRAUDGUARD_RESOLUTION_MAX_LOGICAL_CALLS": "200",
        "FRAUDGUARD_RESOLUTION_MAX_HTTP_REQUESTS": "200",
        "FRAUDGUARD_RESOLUTION_MAX_TOOL_CALLS": "300",
        "FRAUDGUARD_RESOLUTION_MAX_ITERATIONS": "200",
        "FRAUDGUARD_RESOLUTION_DEADLINE_SECONDS": "3600",
        "FRAUDGUARD_RESOLUTION_MAX_COST_USD": "1.00",
    })
    result = subprocess.run([sys.executable, "-c", "from fraudguard import config; print('limits-ok')"],
        env=environment, capture_output=True, text=True, timeout=20, check=False)
    assert result.returncode == 0, result.stderr
    assert "limits-ok" in result.stdout

    environment["FRAUDGUARD_RESOLUTION_DEADLINE_SECONDS"] = "3601"
    rejected = subprocess.run([sys.executable, "-c", "from fraudguard import config"],
        env=environment, capture_output=True, text=True, timeout=20, check=False)
    assert rejected.returncode != 0
    assert "fuera de los máximos de seguridad" in rejected.stderr


def test_legacy_configuration_version_accepts_selection_mode_change():
    engine = _engine()
    try:
        from fraudguard.configuration_store import _canonical
        before = active_configuration(engine)
        legacy = dict(before["payload"])
        legacy["resolution"] = dict(legacy["resolution"])
        legacy["resolution"].pop("generative_selection_mode")
        legacy["resolution"].pop("max_selected_cases")
        with engine.begin() as conn:
            conn.execute(update(configuration_versions).where(
                configuration_versions.c.version_id == before["version_id"]).values(
                    payload_json=_canonical(legacy)))
        normalized = active_configuration(engine)
        assert normalized["payload"]["resolution"]["generative_selection_mode"] == "LIMITED"
        assert normalized["payload"]["resolution"]["max_selected_cases"] == normalized["payload"]["resolution"]["max_cases_per_batch"]
        applied = apply_changes(engine, expected_version_id=before["version_id"],
            changes={"resolution.generative_selection_mode": "ALL_ELIGIBLE"},
            actor_ref="admin-test", reason="Offline legacy configuration compatibility test")
        assert applied["payload"]["resolution"]["generative_selection_mode"] == "ALL_ELIGIBLE"
        assert applied["payload"]["resolution"]["max_cases_per_batch"] == normalized["payload"]["resolution"]["max_cases_per_batch"]
    finally:
        engine.dispose()
