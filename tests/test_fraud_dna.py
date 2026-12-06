"""Fraud DNA deterministic math, quality-gate, leakage, persistence and shadow regressions."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pandas as pd
import pytest
from pydantic import ValidationError
from sqlalchemy import inspect, text
from sqlalchemy import create_engine

from fraudguard import config
from fraudguard.agents import AuditorAgent, ClasificadorAgent, IngestaAgent
from fraudguard.audit import AuditLog
from fraudguard.fraud_dna import (
    FraudDnaConfig,
    FraudDnaEngine,
    _distribution,
    _product_mix_tv,
    data_quality_gate,
)
from fraudguard.fraud_dna_store import create_schema, fraud_dna_events, fraud_dna_profiles, persist_shadow
from fraudguard.schemas import (
    AuditorOutput,
    FraudDnaEvent,
    FraudDnaSourceManifest,
    IngestaInput,
)
from scripts.generate_fraud_dna_data import generate


@pytest.fixture(scope="module")
def dataset():
    event_rows, target_rows, labels, manifest_raw = generate(seed=1207, days=200, entities=28)
    events = [FraudDnaEvent.model_validate(r) for r in event_rows]
    targets = [FraudDnaEvent.model_validate(r) for r in target_rows]
    manifest = FraudDnaSourceManifest.model_validate(manifest_raw)
    return events, targets, labels, manifest


@pytest.fixture
def engine():
    return FraudDnaEngine(FraudDnaConfig(min_observations=15, min_history_days=30,
                                         stale_after_days=30, window_min_observations=3,
                                         min_source_coverage_days=120))


def test_generator_has_complete_reproducible_200_day_history(dataset):
    events, _, _, manifest = dataset
    gate = data_quality_gate(events, manifest, minimum_coverage_days=120)
    assert gate.eligible and gate.coverage_days == 200
    assert gate.events_seen == manifest.declared_event_count
    assert gate.entities_seen == manifest.declared_entity_count
    assert manifest.ground_truth_separate and manifest.selection_policy == "all_events"


def test_generator_labels_are_separate_from_event_contract(dataset):
    _, targets, labels, _ = dataset
    assert len(targets) == len(labels) == 7
    assert all("expected_behavior" not in event.model_dump() for event in targets)
    with pytest.raises(ValidationError):
        FraudDnaEvent.model_validate({**targets[0].model_dump(mode="json"), "isFraud": 1})


def test_event_contract_rejects_clear_or_mismatched_identifiers(dataset):
    _, targets, _, _ = dataset
    target = targets[0].model_dump(mode="json")
    with pytest.raises(ValidationError):
        FraudDnaEvent.model_validate({**target, "entity_id": "customer-123"})
    with pytest.raises(ValidationError):
        FraudDnaEvent.model_validate({**target, "pseudonymization_version": "hmac_sha256_v1"})


def test_normal_behavior_has_active_profile_and_7_30_90_180_windows(dataset, engine):
    events, targets, _, _ = dataset
    output = engine.assess(events, dataset[3], [targets[0]])
    assert output.status == "AVAILABLE"
    assessment = output.assessments[0]
    assert assessment.profile_state.state == "ACTIVE"
    assert [w.window_days for w in assessment.windows] == [7, 30, 90, 180]
    assert all(w.evaluated for w in assessment.windows)


def test_monetary_deviation_compared_to_prior_robust_profile(dataset, engine):
    events, targets, _, manifest = dataset
    output = engine.assess(events, manifest, [targets[3]])  # abrupt pattern
    amount = output.assessments[0].windows[0].amount
    assert amount.evaluated and amount.robust_z is not None and amount.robust_z > 2
    assert amount.observed == targets[3].amount


def test_frequency_and_burst_behavior_are_visible_without_fraud_score(dataset, engine):
    events, targets, _, manifest = dataset
    output = engine.assess(events, manifest, [targets[4]])  # bursty entity
    assessment = output.assessments[0]
    assert assessment.windows[0].daily_frequency.observed is not None
    assert assessment.windows[0].interarrival_minutes.n >= 2
    assert not hasattr(assessment, "fraud_probability")
    assert not hasattr(assessment, "anomaly_score")


def test_gradual_and_abrupt_change_comparisons_are_separate(dataset, engine):
    events, targets, _, manifest = dataset
    gradual = engine.assess_event(events, targets[2], manifest).windows[1]
    abrupt = engine.assess_event(events, targets[3], manifest).windows[1]
    assert gradual.amount_change_ratio is not None
    assert abrupt.amount_change_ratio is not None
    assert gradual.product_mix_total_variation is not None
    assert abrupt.recent_frequency_per_day is not None


def test_new_card_device_region_and_product_detected_only_with_history(dataset, engine):
    events, targets, _, manifest = dataset
    novelty = engine.assess_event(events, targets[6], manifest).novelty
    assert novelty.evaluable
    assert novelty.card_new is True and novelty.device_new is True
    assert novelty.region_new is True and novelty.product_new is True


def test_new_client_is_new_not_fraud_and_has_unavailable_novelty(dataset, engine):
    events, targets, _, manifest = dataset
    fresh = targets[0].model_copy(update={
        "event_id": "syn_evt_" + "f" * 24,
        "entity_id": "syn_ent_" + "e" * 24,
    })
    assessment = engine.assess_event(events, fresh, manifest)
    assert assessment.profile_state.state == "NEW"
    assert assessment.profile_state.reason == "no_prior_events"
    assert not assessment.novelty.evaluable


def test_insufficient_profile_state_is_distinct_from_new(dataset, engine):
    events, targets, _, manifest = dataset
    entity = "syn_ent_" + "d" * 24
    first = events[0].model_copy(update={"entity_id": entity, "event_time": manifest.coverage_start_at + timedelta(days=5)})
    second = first.model_copy(update={"event_id": "syn_evt_" + "a" * 24,
                                      "event_time": manifest.coverage_end_at - timedelta(days=1)})
    target = targets[0].model_copy(update={"event_id": "syn_evt_" + "b" * 24, "entity_id": entity})
    assessment = engine.assess_event([first, second], target, manifest)
    assert assessment.profile_state.state == "INSUFFICIENT"
    assert assessment.profile_state.reason == "minimum_observations"


def test_stale_profile_is_distinct_from_insufficient(dataset, engine):
    events, targets, _, manifest = dataset
    stale_target = targets[0].model_copy(update={"event_time": manifest.coverage_end_at + timedelta(days=45)})
    assessment = engine.assess_event(events, stale_target, manifest)
    assert assessment.profile_state.state == "STALE"
    assert assessment.profile_state.reason == "stale_profile"


def test_missing_optional_attributes_are_not_reported_as_new(dataset, engine):
    events, targets, _, manifest = dataset
    target = targets[6].model_copy(update={"card_id": None, "device_id": None, "region_id": None})
    novelty = engine.assess_event(events, target, manifest).novelty
    assert novelty.evaluable and novelty.card_new is None and novelty.device_new is None
    assert novelty.region_new is None and novelty.reason == "attribute_missing"


def test_mad_and_iqr_zero_produces_non_evaluable_distribution():
    result = _distribution([12.0] * 8, 400.0, 5, None)
    assert not result.evaluated and result.reason == "zero_mad_and_iqr"
    assert result.robust_z is None and result.scale_method == "none"


def test_mad_zero_uses_iqr_fallback():
    result = _distribution([1, 1, 1, 1, 1, 2, 3, 4], 8, 5, None)
    assert result.mad == 0 and result.iqr > 0
    assert result.evaluated and result.scale_method == "iqr" and result.robust_z > 0


def test_preregistered_amount_math_median_and_known_deviation():
    values = [10.0, 20.0, 30.0]
    median_event = _distribution(values, 20.0, 3, None)
    known_deviation = _distribution(values, 40.0, 3, None)
    assert median_event.median == 20 and median_event.robust_z == 0
    assert median_event.mad == 10 and median_event.q1 == 15 and median_event.q3 == 25
    assert median_event.iqr == 10 and median_event.scale_method == "mad"
    assert known_deviation.robust_z == pytest.approx(1.349)


def test_preregistered_mix_total_variation_endpoints():
    same_a = [SimpleNamespace(product="goods"), SimpleNamespace(product="cash")]
    same_b = [SimpleNamespace(product="goods"), SimpleNamespace(product="cash")]
    disjoint = [SimpleNamespace(product="digital"), SimpleNamespace(product="digital")]
    assert _product_mix_tv(same_a, same_b) == 0
    assert _product_mix_tv(same_a, disjoint) == 1


def _controlled_history(template, entity_id, start, daily_spec, hour=6):
    rows = []
    counter = 0
    for day_offset, (count, amount, product) in enumerate(daily_spec):
        day = (start + timedelta(days=day_offset)).replace(hour=0, minute=0, second=0, microsecond=0)
        for index in range(count):
            moment = day + timedelta(hours=hour + index)
            rows.append(template.model_copy(update={
                "event_id": f"syn_evt_{counter:024x}", "entity_id": entity_id,
                "event_time": moment, "amount": amount, "product": product,
            }))
            counter += 1
    return rows


def test_preregistered_stable_periods_have_zero_changes_and_mix(dataset):
    _, targets, _, manifest = dataset
    target_time = manifest.coverage_end_at - timedelta(days=1) + timedelta(hours=12)
    target = targets[0].model_copy(update={"event_id": "syn_evt_" + "9" * 24,
                                          "entity_id": "syn_ent_" + "8" * 24,
                                          "event_time": target_time, "amount": 10, "product": "goods"})
    start = target_time - timedelta(days=60)
    history = _controlled_history(target, target.entity_id, start,
                                  [(1, 10.0, "goods")] * 60, hour=18)
    engine = FraudDnaEngine(FraudDnaConfig(min_observations=5, min_history_days=1,
                                           window_min_observations=3, min_source_coverage_days=120))
    window = engine.assess_event(history, target, manifest).windows[1]
    assert window.frequency_change_ratio == pytest.approx(0)
    assert window.amount_change_ratio == pytest.approx(0)
    assert window.product_mix_total_variation == pytest.approx(0)


def test_preregistered_known_frequency_and_amount_increments(dataset):
    _, targets, _, manifest = dataset
    target_time = manifest.coverage_end_at - timedelta(days=1) + timedelta(hours=12)
    target = targets[0].model_copy(update={"event_id": "syn_evt_" + "9" * 24,
                                          "entity_id": "syn_ent_" + "8" * 24,
                                          "event_time": target_time, "amount": 20, "product": "digital"})
    start = target_time - timedelta(days=60)
    history = _controlled_history(target, target.entity_id, start,
        [(1, 10.0, "goods")] * 30 + [(2, 20.0, "digital")] * 30, hour=18)
    engine = FraudDnaEngine(FraudDnaConfig(min_observations=5, min_history_days=1,
                                           window_min_observations=3, min_source_coverage_days=120))
    window = engine.assess_event(history, target, manifest).windows[1]
    assert window.recent_frequency_per_day == pytest.approx(2)
    assert window.prior_frequency_per_day == pytest.approx(1)
    assert window.frequency_change_ratio == pytest.approx(1)
    assert window.amount_change_ratio == pytest.approx(1)
    assert window.product_mix_total_variation == pytest.approx(1)


def test_partial_day_frequency_compares_same_elapsed_time(dataset):
    _, targets, _, manifest = dataset
    target_time = manifest.coverage_end_at - timedelta(days=1) + timedelta(hours=12)
    target = targets[0].model_copy(update={"event_id": "syn_evt_" + "9" * 24,
                                          "entity_id": "syn_ent_" + "8" * 24,
                                          "event_time": target_time, "amount": 10, "product": "goods"})
    start = target_time - timedelta(days=30)
    history = _controlled_history(target, target.entity_id, start,
                                  [(1, 10.0, "goods")] * 30)
    engine = FraudDnaEngine(FraudDnaConfig(min_observations=5, min_history_days=1,
                                           window_min_observations=3, min_source_coverage_days=120))
    window = engine.assess_event(history, target, manifest).windows[0]
    assert window.frequency_observed_unit == "events_in_calendar_day_prefix"
    assert window.frequency_elapsed_fraction == pytest.approx(0.5)
    assert window.daily_frequency.observed == 1
    assert window.daily_frequency.median == 1
    assert window.calendar_daily_frequency.median == 1


def test_preregistered_burst_intervals_are_ten_minutes(dataset):
    _, targets, _, manifest = dataset
    target_time = manifest.coverage_end_at - timedelta(days=1) + timedelta(hours=23)
    target = targets[0].model_copy(update={"event_id": "syn_evt_" + "9" * 24,
                                          "entity_id": "syn_ent_" + "8" * 24,
                                          "event_time": target_time})
    history = [target.model_copy(update={"event_id": f"syn_evt_{i:024x}",
                                         "event_time": target_time - timedelta(minutes=30 - i * 10)})
               for i in range(3)]
    engine = FraudDnaEngine(FraudDnaConfig(min_observations=2, min_history_days=1,
                                           window_min_observations=2, min_source_coverage_days=120))
    window = engine.assess_event(history, target, manifest).windows[0]
    assert window.interarrival_minutes.median == pytest.approx(10)
    assert window.interarrival_minutes.n == 2


def test_duplicate_events_fail_data_quality_gate(dataset):
    events, _, _, manifest = dataset
    gate = data_quality_gate([*events, events[0]], manifest, 120)
    assert not gate.eligible and "duplicate_event_id" in gate.reasons
    assert "declared_event_count_mismatch" in gate.reasons


def test_out_of_order_events_are_sorted_before_calculation(dataset, engine):
    events, targets, _, manifest = dataset
    normal = engine.assess_event(events, targets[0], manifest)
    reversed_result = engine.assess_event(list(reversed(events)), targets[0], manifest)
    assert normal.model_dump() == reversed_result.model_dump()


def test_timestamp_ties_use_same_strictly_prior_history(dataset, engine):
    events, targets, _, manifest = dataset
    tie_a = targets[0].model_copy(update={"event_id": "syn_evt_" + "1" * 24})
    tie_b = targets[0].model_copy(update={"event_id": "syn_evt_" + "2" * 24, "amount": targets[0].amount * 2})
    a, b = engine.assess_event(events, tie_a, manifest), engine.assess_event(events, tie_b, manifest)
    assert a.profile_state.n_observations == b.profile_state.n_observations
    for wa, wb in zip(a.windows, b.windows):
        assert wa.n_events == wb.n_events
        assert wa.daily_frequency.model_dump(exclude={"observed", "robust_z"}) == \
            wb.daily_frequency.model_dump(exclude={"observed", "robust_z"})


def test_alert_selected_and_incomplete_sources_are_rejected(dataset):
    events, _, _, manifest = dataset
    selected = manifest.model_copy(update={"provenance": "alert_selected_demo", "selection_policy": "selected_alerts"})
    gate = data_quality_gate(events, selected, 120)
    assert not gate.eligible and "alert_selected_source_not_eligible" in gate.reasons
    incomplete = manifest.model_copy(update={"event_stream_complete": False})
    assert "source_not_declared_complete" in data_quality_gate(events, incomplete, 120).reasons


def test_hex_identifier_without_explicit_valid_namespace_is_not_accepted(dataset):
    events, _, _, manifest = dataset
    legacy = manifest.model_copy(update={"identifier_namespace": "demo_legacy",
                                         "pseudonymization_version": "demo_legacy_v0"})
    gate = data_quality_gate(events, legacy, 120)
    assert not gate.eligible
    assert "legacy_demo_identifier_namespace_not_eligible" in gate.reasons
    assert "event_manifest_provenance_mismatch" in gate.reasons


def test_future_event_changes_do_not_change_past_snapshot(dataset, engine):
    events, targets, _, manifest = dataset
    target = targets[0]
    before = engine.assess_event(events, target, manifest)
    future_time = target.event_time + timedelta(days=1)
    future = events[0].model_copy(update={"event_id": "syn_evt_" + "c" * 24,
                                         "entity_id": target.entity_id, "event_time": future_time,
                                         "amount": 999999.0})
    after = engine.assess_event([*events, future], target, manifest)
    assert before.model_dump() == after.model_dump()


def test_eighteen_hundred_day_window_requires_actual_coverage(dataset, engine):
    events, targets, _, manifest = dataset
    short_manifest = manifest.model_copy(update={
        "coverage_end_at": manifest.coverage_start_at + timedelta(days=120),
        "declared_event_count": manifest.declared_event_count,
    })
    assessment = engine.assess_event(events, targets[0], short_manifest)
    assert assessment.windows[-1].window_days == 180
    assert not assessment.windows[-1].evaluated
    assert assessment.windows[-1].reason == "source_coverage_insufficient"


def test_shadow_integration_is_disabled_or_unavailable_without_changing_auditor_result(tmp_path, monkeypatch):
    from fraudguard.schemas import IngestaOutput, CasoSegmentado, Transaccion

    when = datetime(2025, 5, 1, 12, tzinfo=timezone.utc)
    transaction = Transaccion(transaction_id=9, fecha_hora=when, cliente_id="syn_ent_" + "9" * 24,
                              monto=25, producto="goods", segmento_tx="Bajo")
    input_data = IngestaOutput(
        id_alerta="ALR-DNA-TEST", corte="12:00", n_transacciones=1, pii_removida=[],
        casos=[CasoSegmentado(cliente_id=transaction.cliente_id, segmento="Bajo", n_tx=1,
                              monto_total=25, transacciones=[transaction])],
        id_provenance="synthetic_sha256_v1",
    )
    profiles = pd.DataFrame(columns=["dias_activos", "tx_diarias_media", "tx_diarias_std", "tx_total",
                                     "monto_medio", "monto_std", "monto_max"]).rename_axis("cliente_id")
    lists = {"clientes": set(), "tarjetas": set(), "dispositivos": set(), "dominios_email_riesgo": set()}
    audit = AuditLog(tmp_path / "dna-shadow.sqlite")
    monkeypatch.setattr(config, "DNA_EVENTS_PATH", "")
    monkeypatch.setattr(config, "DNA_MANIFEST_PATH", "")
    disabled = AuditorAgent(audit, "run-disabled", profiles, lists, usar_modelo=False,
                            fraud_dna_enabled=False).run(input_data)
    unavailable = AuditorAgent(audit, "run-unavailable", profiles, lists, usar_modelo=False,
                               fraud_dna_enabled=True).run(input_data)
    disabled_decisions = ClasificadorAgent(audit, "run-disabled", llm=None).run(disabled)
    unavailable_decisions = ClasificadorAgent(audit, "run-unavailable", llm=None).run(unavailable)
    assert disabled.fraud_dna.status == "DISABLED"
    assert unavailable.fraud_dna.status == "SOURCE_UNAVAILABLE"
    assert disabled.casos == unavailable.casos
    assert disabled_decisions == unavailable_decisions
    assert "fraud_dna" not in __import__(
        "fraudguard.agents.clasificador", fromlist=["_prompt_casos"]
    )._prompt_casos(unavailable, unavailable.casos)


def test_available_shadow_profile_does_not_change_auditor_or_classifier(tmp_path, monkeypatch):
    import csv
    import json
    from fraudguard.fraud_dna_store import create_schema
    from fraudguard.schemas import FraudDnaEvent

    event_rows, target_rows, _, manifest_raw = generate(seed=915, days=200, entities=28)
    client_id = "syn_ent_" + "7" * 24
    for row in event_rows:
        row["entity_id"] = client_id
    manifest_raw["declared_entity_count"] = 1
    manifest_path, events_path = tmp_path / "manifest.json", tmp_path / "events.csv"
    manifest_path.write_text(json.dumps(manifest_raw), encoding="utf-8")
    with events_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(FraudDnaEvent.model_fields))
        writer.writeheader()
        writer.writerows(event_rows)

    from fraudguard.schemas import IngestaOutput, CasoSegmentado, Transaccion
    target_time = datetime.fromisoformat(target_rows[0]["event_time"])
    transaction = Transaccion(transaction_id=17, fecha_hora=target_time, cliente_id=client_id,
                              monto=25, producto="goods", segmento_tx="Bajo")
    input_data = IngestaOutput(
        id_alerta="ALR-DNA-ACTIVE", corte="12:00", n_transacciones=1, pii_removida=[],
        casos=[CasoSegmentado(cliente_id=client_id, segmento="Bajo", n_tx=1,
                              monto_total=25, transacciones=[transaction])],
        id_provenance="synthetic_sha256_v1",
    )
    profiles = pd.DataFrame(columns=["dias_activos", "tx_diarias_media", "tx_diarias_std", "tx_total",
                                     "monto_medio", "monto_std", "monto_max"]).rename_axis("cliente_id")
    lists = {"clientes": set(), "tarjetas": set(), "dispositivos": set(), "dominios_email_riesgo": set()}
    audit = AuditLog(tmp_path / "dna-active.sqlite")
    create_schema(audit.engine)
    monkeypatch.setattr(config, "DNA_EVENTS_PATH", str(events_path))
    monkeypatch.setattr(config, "DNA_MANIFEST_PATH", str(manifest_path))
    monkeypatch.setattr(config, "DNA_MIN_OBSERVATIONS", 15)
    monkeypatch.setattr(config, "DNA_MIN_HISTORY_DAYS", 30)
    monkeypatch.setattr(config, "DNA_STALE_AFTER_DAYS", 30)
    monkeypatch.setattr(config, "DNA_WINDOW_MIN_OBSERVATIONS", 3)
    monkeypatch.setattr(config, "DNA_MIN_SOURCE_COVERAGE_DAYS", 120)
    disabled = AuditorAgent(audit, "run-disabled", profiles, lists, usar_modelo=False,
                            fraud_dna_enabled=False).run(input_data)
    active = AuditorAgent(audit, "run-active", profiles, lists, usar_modelo=False,
                          fraud_dna_enabled=True).run(input_data)
    assert active.fraud_dna.status == "AVAILABLE"
    assert disabled.casos == active.casos
    assert ClasificadorAgent(audit, "run-disabled", llm=None).run(disabled) == \
        ClasificadorAgent(audit, "run-active", llm=None).run(active)
    with audit.engine.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM fraud_dna_profiles")).scalar_one() == 4


def test_shadow_store_is_additive_immutable_and_idempotent(dataset, engine, tmp_path):
    events, targets, _, manifest = dataset
    output = engine.assess(events, manifest, targets[:1])
    db = create_engine(f"sqlite:///{tmp_path / 'dna.sqlite'}")
    with db.begin() as conn:
        conn.execute(text("CREATE TABLE historical_rows (value TEXT)"))
        conn.execute(text("INSERT INTO historical_rows VALUES ('preserve')"))
    create_schema(db)
    create_schema(db)
    n1 = persist_shadow(db, events, targets[:1], output.assessments)
    n2 = persist_shadow(db, events, targets[:1], output.assessments)
    inspector = inspect(db)
    assert n1 > 0 and n2 == 0
    assert {"fraud_dna_events", "fraud_dna_profiles", "historical_rows"} <= set(inspector.get_table_names())
    with db.connect() as conn:
        assert conn.execute(text("SELECT value FROM historical_rows")).scalar_one() == "preserve"
        assert conn.execute(text("SELECT COUNT(*) FROM fraud_dna_profiles")).scalar_one() == 4
    db.dispose()
