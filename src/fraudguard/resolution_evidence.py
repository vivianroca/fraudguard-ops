"""Trusted, run-scoped evidence adapter for the experimental Resolution Agent."""
from __future__ import annotations

import hashlib
import base64
import json
import math
import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import MetaData, Table, and_, func, inspect, or_, select

from fraudguard import config
from fraudguard.audit import casos, ejecuciones
from fraudguard.resolution_store import ResolutionScopeError
from fraudguard.schemas import ResolutionEvidence

_SAFE_RULE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_SAFE_CODE = re.compile(r"^[a-z][a-z0-9_:-]{0,79}$")
COMPONENT_VERSION = "resolution-evidence-v1"
DNA_SNAPSHOT_SELECTION_VERSION = "resolution-dna-select-v2"
SOURCE_FINGERPRINT_VERSION = "resolution-source-v2-stable"


def _opaque_network_reference(prefix: str, value: str) -> str:
    """Create a stable, non-reversible reference token for hashed graph IDs."""
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    token = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return f"{prefix}-{token}"


def _stable_availability_for_fingerprint(availability: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Keep source state/coverage in identity while excluding non-repeatable read timings."""
    return {case_ref: {source: {key: value for key, value in state.items()
        if not key.endswith("_elapsed_ms")} for source, state in sources.items()}
        for case_ref, sources in availability.items()}


@dataclass(frozen=True)
class ResolutionSnapshot:
    operational_run_id: str
    run_started_at: datetime
    case_records: tuple[dict[str, Any], ...]
    evidence_by_case: dict[str, tuple[ResolutionEvidence, ...]]
    availability_by_case: dict[str, dict[str, Any]]
    population_analysis: dict[str, Any]
    elapsed_ms: float
    rows_read: int
    source_fingerprint: str
    evaluation_as_of: datetime | None = None

    @property
    def case_refs(self) -> tuple[str, ...]:
        return tuple(row["case_ref"] for row in self.case_records)

    @property
    def evidence_catalog(self) -> dict[str, ResolutionEvidence]:
        return {item.evidence_ref: item for rows in self.evidence_by_case.values() for item in rows}


def build_resolution_snapshot(engine, operational_run_id: str, *, max_cases: int | None = None,
                              include_experimental_sources: bool = True,
                              as_of_override: datetime | None = None) -> ResolutionSnapshot:
    """Read one complete operational population and build minimised, case-specific evidence.

    Population reads are complete or rejected; this adapter never truncates cases to fit a payload.
    Experimental profile/network sources are attached only after reusing Investigator's lineage,
    namespace and strict as-of checks. Fraud Memory is never represented as evidence of a case fact.
    """
    started = time.monotonic()
    limit = max_cases if max_cases is not None else config.RESOLUTION_MAX_CASES_PER_RUN
    if not 1 <= limit <= config.RESOLUTION_MAX_CASES_PER_RUN:
        raise ValueError("resolution_case_limit_invalid")
    with engine.connect() as conn:
        run_row = conn.execute(select(ejecuciones).where(
            ejecuciones.c.run_id == operational_run_id)).mappings().first()
        if run_row is None or run_row["estado"] != "completado":
            raise ResolutionScopeError("operational execution is missing or incomplete")
        rows = conn.execute(select(casos).where(casos.c.run_id == operational_run_id)
                            .order_by(casos.c.id.asc())).mappings().all()
    if not rows:
        raise ResolutionScopeError("operational execution has no persisted cases")
    if len(rows) > limit:
        raise ResolutionScopeError("operational population exceeds Resolution case limit; no sampling applied")

    rank = {config.CAT_FRAUDE: 0, config.CAT_SEGUIMIENTO: 1, config.CAT_FP: 2}
    ordered = sorted(rows, key=lambda row: (rank.get(row["categoria"], 99),
                                             row["prioridad"] != "Alta",
                                             -(row["score_modelo"] or 0), row["id"]))
    run_started_at = _as_utc(run_row.get("inicio"))
    from fraudguard.unified_dataset import data_as_of_for_run
    evaluation_as_of = as_of_override or _as_utc(data_as_of_for_run(
        engine, operational_run_id, run_row.get("inicio")))
    rule_catalog = config.rules().get("reglas", {})
    records: list[dict[str, Any]] = []
    evidence_by_case: dict[str, tuple[ResolutionEvidence, ...]] = {}
    availability_by_case: dict[str, dict[str, Any]] = {}
    for position, row in enumerate(ordered, start=1):
        case_ref = f"CASE-{position:04d}"
        activated_rule_ids, rules_present = _json_list(row.get("reglas_activadas"))
        finding_items, findings_present = _json_list(row.get("hallazgos"))
        if rules_present and len(activated_rule_ids) > 20:
            raise ResolutionScopeError("case rule evidence exceeds the supported complete-evidence bound")
        case_evidence, rule_evidence, score_evidence, review_evidence = _operational_evidence(
            operational_run_id, case_ref, evaluation_as_of, row, activated_rule_ids, finding_items,
            rule_catalog, rules_present, findings_present)
        sources = [case_evidence]
        sources.extend(score_evidence)
        sources.extend(rule_evidence)
        sources.extend(review_evidence)
        availability = {
            "operational_case": {"status": "AVAILABLE", "reason": None},
            "risk_model": {"status": "AVAILABLE" if score_evidence else "UNAVAILABLE",
                           "reason": None if score_evidence else "model_score_missing"},
            "operational_rules": {"status": "AVAILABLE" if rules_present else "UNAVAILABLE",
                                  "reason": None if rules_present else "rule_evidence_missing"},
            "human_review": {"status": "AVAILABLE" if row.get("escalado_humano") is not None else "UNAVAILABLE",
                             "reason": None if row.get("escalado_humano") is not None else "review_flag_missing"},
            "fraud_dna": {"status": "UNAVAILABLE", "reason": "no_compatible_snapshot"},
            "fraud_network": {"status": "UNAVAILABLE", "reason": "no_compatible_snapshot"},
            "fraud_memory": {"status": "UNAVAILABLE", "reason": "context_not_case_evidence"},
        }
        if include_experimental_sources:
            optional, optional_availability = _compatible_experimental_evidence(
            engine, row, operational_run_id, case_ref, evaluation_as_of)
            sources.extend(optional)
            availability.update(optional_availability)
        evidence_by_case[case_ref] = tuple(sources)
        availability_by_case[case_ref] = availability
        rules = [{"rule_id": item.metrics["rule_id"], "name": item.summary}
                 for item in rule_evidence if item.metrics.get("rule_id")]
        missing = []
        for key, value in (("model_score", row.get("score_modelo")),
                           ("rule_score", row.get("score_reglas")),
                           ("human_review", row.get("escalado_humano")),
                           ("rules", row.get("reglas_activadas")),
                           ("transaction_count", row.get("n_tx"))):
            if value is None:
                missing.append(key)
        records.append({"case_ref": case_ref,
            "as_of": evaluation_as_of.isoformat() if evaluation_as_of else None,
            "category": row.get("categoria") if row.get("categoria") in config.CATEGORIAS else None,
            "priority": row.get("prioridad") if row.get("prioridad") in {"Alta", "Media", "Baja"} else None,
            "model_score": _finite(row.get("score_modelo")), "rule_score": _finite(row.get("score_reglas")),
            "transaction_count": _finite(row.get("n_tx")),
            "human_review": None if row.get("escalado_humano") is None else bool(row["escalado_humano"]),
            "rules": rules, "missing_fields": missing,
            "evidence_refs": [item.evidence_ref for item in sources]})

    population = _population_analysis(records, operational_run_id)
    # Runtime measurements remain in telemetry, but are not source identity: including them made
    # an unchanged DNA/Network snapshot hash differently on each read and blocked policy replay.
    stable_availability = _stable_availability_for_fingerprint(availability_by_case)
    fingerprint_input = {"fingerprint_version": SOURCE_FINGERPRINT_VERSION,
        "run_id": operational_run_id, "cases": records,
        "evidence": {ref: [item.model_dump(mode="json") for item in sorted(items,
            key=lambda evidence: evidence.evidence_ref)] for ref, items in evidence_by_case.items()},
        "availability": stable_availability}
    source_fingerprint = hashlib.sha256(json.dumps(fingerprint_input, sort_keys=True,
        ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()
    return ResolutionSnapshot(operational_run_id=operational_run_id, run_started_at=run_started_at,
        evaluation_as_of=evaluation_as_of,
        case_records=tuple(records), evidence_by_case=evidence_by_case,
        availability_by_case=availability_by_case, population_analysis=population,
        elapsed_ms=round((time.monotonic() - started) * 1000, 3), rows_read=len(rows),
        source_fingerprint=source_fingerprint)


def _operational_evidence(run_id, case_ref, as_of, row, activated_rule_ids, findings,
                          rule_catalog, rules_present, findings_present):
    limitations = []
    category = row.get("categoria") if row.get("categoria") in config.CATEGORIAS else None
    priority = row.get("prioridad") if row.get("prioridad") in {"Alta", "Media", "Baja"} else None
    score = _finite(row.get("score_modelo"))
    rule_score = _finite(row.get("score_reglas"))
    tx_count = _finite(row.get("n_tx"))
    amount = _finite(row.get("monto_total"))
    metrics = {key: value for key, value in {"model_score": score, "rule_score": rule_score,
        "transaction_count": tx_count, "total_amount": amount,
        "category": category, "priority": priority,
        "human_review_required": (None if row.get("escalado_humano") is None
                                  else bool(row["escalado_humano"]))}.items() if value is not None}
    if not category: limitations.append("category_unavailable")
    if not priority: limitations.append("priority_unavailable")
    case_item = ResolutionEvidence(evidence_ref=f"RES-EV-{case_ref}-SUMMARY", source="operational_case",
        summary="Persisted operational case fields; values remain distinct from the experimental recommendation.",
        operational_run_id=run_id, case_ref=case_ref, observed_at=as_of, window=None, metrics=metrics,
        limitations=limitations, provenance="postgres_operational_cases", component_version=COMPONENT_VERSION)

    rule_items: list[ResolutionEvidence] = []
    if rules_present:
        valid_ids = all(isinstance(value, str) and _SAFE_RULE.fullmatch(value)
                        and value in rule_catalog for value in activated_rule_ids)
        rules_present = rules_present and valid_ids
        finding_by_rule = {str(item.get("regla_id")): item for item in findings
                           if isinstance(item, dict)} if findings_present else {}
        for index, raw_rule_id in enumerate(dict.fromkeys(activated_rule_ids), start=1):
            rule_id = str(raw_rule_id)
            if not _SAFE_RULE.fullmatch(rule_id):
                continue
            definition = rule_catalog.get(rule_id, {})
            finding = finding_by_rule.get(rule_id, {})
            name = str(definition.get("nombre") or finding.get("nombre") or rule_id)[:180]
            rule_items.append(ResolutionEvidence(
                evidence_ref=f"RES-EV-{case_ref}-RULE-{index:02d}", source="operational_rules",
                summary=f"Recorded rule {rule_id}: {name}", operational_run_id=run_id, case_ref=case_ref,
                observed_at=as_of, window=None, metrics={"rule_id": rule_id, "rule_count": 1,
                    "critical_rule": bool(definition.get("dura") or finding.get("dura"))},
                limitations=["rule_hit_does_not_confirm_fraud"] +
                    ([] if findings_present and rule_id in finding_by_rule else ["finding_detail_unavailable"]),
                provenance="postgres_persisted_rule_activation",
                component_version=COMPONENT_VERSION))
    # The empty set is evidence only when the persisted field is present and valid JSON.
    if rules_present and not rule_items:
        rule_items.append(ResolutionEvidence(evidence_ref=f"RES-EV-{case_ref}-RULESET",
            source="operational_rules", summary="No rule finding is recorded for this case.",
            operational_run_id=run_id, case_ref=case_ref, observed_at=as_of, window=None,
            metrics={"active_rule_count": 0}, limitations=["absence_of_rule_hit_is_not_legitimacy_evidence"],
            provenance="postgres_persisted_findings", component_version=COMPONENT_VERSION))
    score_items = []
    if score is not None or rule_score is not None:
        score_items.append(ResolutionEvidence(evidence_ref=f"RES-EV-{case_ref}-SCORES",
            source="risk_model", summary="Persisted model and rule scores; scores are not calibrated probabilities.",
            operational_run_id=run_id, case_ref=case_ref, observed_at=as_of, window=None,
            metrics={key: value for key, value in {"model_score": score, "rule_score": rule_score}.items()
                     if value is not None}, limitations=["stored_scores_not_calibrated_fraud_probabilities"],
            provenance="postgres_operational_case_scores", component_version=COMPONENT_VERSION))
    review_items = []
    if row.get("escalado_humano") is not None:
        review_items.append(ResolutionEvidence(evidence_ref=f"RES-EV-{case_ref}-HITL",
            source="human_review", summary="Persisted human-review requirement flag; no human decision is inferred.",
            operational_run_id=run_id, case_ref=case_ref, observed_at=as_of, window=None,
            metrics={"human_review_required": bool(row["escalado_humano"])}, limitations=[],
            provenance="postgres_operational_case_review_flag", component_version=COMPONENT_VERSION))
    return case_item, rule_items, score_items, review_items


def _compatible_experimental_evidence(engine, row, run_id, case_ref, as_of):
    """Reuse Investigator's lineage/as-of validators; entity IDs remain internal to the adapter."""
    result: list[ResolutionEvidence] = []
    states: dict[str, dict[str, str | None]] = {}
    entity_id = row.get("cliente_id")
    if not entity_id or not as_of:
        return result, {source: {"status": "UNAVAILABLE", "reason": "entity_or_as_of_missing"}
                        for source in ("fraud_dna", "fraud_network")}
    if not config.DNA_ENABLED and not config.NETWORK_ENABLED:
        return result, {"fraud_dna": {"status": "UNAVAILABLE", "reason": "feature_disabled"},
                        "fraud_network": {"status": "UNAVAILABLE", "reason": "feature_disabled"}}
    try:
        from fraudguard.investigator_service import (_event_lineages, _network_context, _snapshot_rows)
        lineages = _event_lineages(engine, entity_id)
    except Exception as exc:
        return result, {source: {"status": "UNAVAILABLE",
            "reason": f"lineage_adapter_error_{type(exc).__name__.lower()}"}
            for source in ("fraud_dna", "fraud_network")}
    try:
        if config.DNA_ENABLED:
            selection_started = time.monotonic()
            dna_rows, dna_selection = _select_relevant_dna_snapshots(
                engine, entity_id, as_of, lineages,
                max_snapshots=config.RESOLUTION_MAX_EVIDENCE_PER_RECOMMENDATION)
            found = False
            fresh_found = False
            dna_window_diagnostics = []
            for index, source_row in enumerate(dna_rows, start=1):
                lineage = (source_row["source_id"], source_row["source_version"],
                           source_row["identifier_namespace"], source_row["pseudonymization_version"],
                           source_row["key_version"])
                payload = _json_object(source_row.get("payload_json"))
                window = payload.get("window") if isinstance(payload.get("window"), dict) else {}
                safe_metrics = {key: number for key, raw in window.items()
                    if key in {"frequency_change_ratio", "amount_change_ratio",
                               "recent_frequency_per_day", "prior_frequency_per_day"}
                    if (number := _finite(raw)) is not None}
                amount_profile = window.get("amount") if isinstance(window.get("amount"), dict) else {}
                # The observed same-time-of-day frequency distribution includes the current
                # event prefix. calendar_daily_frequency intentionally has no observed value.
                frequency_profile = (window.get("daily_frequency")
                                     if isinstance(window.get("daily_frequency"), dict) else {})
                snapshot_as_of = _as_utc(source_row["as_of"])
                snapshot_age_days = max(0.0, (as_of - snapshot_as_of).total_seconds() / 86400)
                snapshot_stale = snapshot_age_days > config.RESOLUTION_DNA_MAX_AGE_DAYS
                stable_metrics: dict[str, Any] = {
                    "profile_state": str(source_row.get("profile_state", "UNKNOWN")),
                    "amount_evaluated": bool(amount_profile.get("evaluated", False)),
                    "amount_evaluation_reason": amount_profile.get("reason"),
                    "frequency_evaluated": bool(frequency_profile.get("evaluated", False)),
                    "frequency_evaluation_reason": frequency_profile.get("reason"),
                    "frequency_observed_unit": str(window.get("frequency_observed_unit", "unknown")),
                    "frequency_elapsed_fraction": _finite(window.get("frequency_elapsed_fraction")),
                    "comparison_period_days": int(source_row["window_days"]),
                    "amount_distribution_n": int(amount_profile.get("n", 0)),
                    "amount_scale_method": str(amount_profile.get("scale_method", "none")),
                    "frequency_distribution_n": int(frequency_profile.get("n", 0)),
                    "frequency_scale_method": str(frequency_profile.get("scale_method", "none")),
                    "snapshot_age_days": round(snapshot_age_days, 3),
                    "snapshot_stale_for_mitigation": snapshot_stale,
                    "profile_version": str(source_row.get("profile_version", "unknown")),
                    "feature_version": str(source_row.get("feature_version", "unknown")),
                }
                for key, raw in (("amount_robust_z", amount_profile.get("robust_z")),
                                 ("frequency_robust_z", frequency_profile.get("robust_z"))):
                    value = _finite(raw)
                    if value is not None:
                        stable_metrics[key] = value
                result.append(ResolutionEvidence(evidence_ref=f"RES-EV-{case_ref}-DNA-{index:02d}",
                    source="fraud_dna", summary=f"Compatible historical Fraud DNA snapshot, {source_row['window_days']} day window.",
                    operational_run_id=run_id, case_ref=case_ref,
                    observed_at=snapshot_as_of, window=f"{source_row['window_days']}d",
                    metrics={"window_days": int(source_row["window_days"]),
                             "observations": int(source_row["n_observations"]),
                             **safe_metrics, **stable_metrics},
                    limitations=["behavioral_anomaly_is_not_fraud_probability"] +
                        (["profile_snapshot_stale_for_resolution_mitigation"] if snapshot_stale else []),
                    provenance="compatible_fraud_dna_snapshot",
                    component_version=str(source_row["source_version"])[:64]))
                def distribution_diagnostic(value):
                    if not isinstance(value, dict): return None
                    return {key: value.get(key) for key in (
                        "n", "observed", "median", "mad", "q1", "q3", "iqr", "robust_z",
                        "scale_method", "evaluated", "reason")}
                dna_window_diagnostics.append({"window_days": int(source_row["window_days"]),
                    "snapshot_as_of": snapshot_as_of.isoformat(), "age_days": round(snapshot_age_days, 3),
                    "profile_state": str(source_row.get("profile_state", "UNKNOWN")),
                    "profile_observations": int(source_row["n_observations"]),
                    "amount": distribution_diagnostic(amount_profile),
                    "daily_frequency": distribution_diagnostic(frequency_profile),
                    "frequency_observed_unit": stable_metrics["frequency_observed_unit"],
                    "frequency_elapsed_fraction": stable_metrics["frequency_elapsed_fraction"],
                    "recent_frequency_per_day": _finite(window.get("recent_frequency_per_day")),
                    "prior_frequency_per_day": _finite(window.get("prior_frequency_per_day")),
                    "frequency_change_ratio": _finite(window.get("frequency_change_ratio")),
                    "amount_change_ratio": _finite(window.get("amount_change_ratio")),
                    "product_mix_total_variation": _finite(window.get("product_mix_total_variation"))})
                found = True
                fresh_found = fresh_found or not snapshot_stale
            states["fraud_dna"] = {
                "status": "AVAILABLE" if fresh_found else ("STALE" if found else "UNAVAILABLE"),
                "reason": None if fresh_found else
                    ("snapshot_age_exceeds_resolution_maximum" if found else "no_compatible_snapshot"),
                **dna_selection,
                "selected_snapshot_count": len(dna_rows),
                "window_diagnostics": dna_window_diagnostics,
                "selection_elapsed_ms": round((time.monotonic() - selection_started) * 1000, 3),
                "selection_version": DNA_SNAPSHOT_SELECTION_VERSION,
            }
        else:
            states["fraud_dna"] = {"status": "UNAVAILABLE", "reason": "feature_disabled"}
    except _DnaSnapshotLimit as exc:
        states["fraud_dna"] = {"status": "UNAVAILABLE",
            "reason": "relevant_snapshot_selection_limit_exceeded", **exc.counts,
            "selection_version": DNA_SNAPSHOT_SELECTION_VERSION}
    except Exception as exc:
        states["fraud_dna"] = {"status": "UNAVAILABLE",
            "reason": f"adapter_error_{type(exc).__name__.lower()}"}
    try:
        if config.NETWORK_ENABLED:
            network_selection_started = time.monotonic()
            from fraudguard.schemas import GraphSnapshot
            network_snapshots, network_selection = _select_relevant_network_snapshots(
                engine, as_of, lineages, max_snapshots=4)
            network_evidence = []
            for selected_snapshot in network_snapshots:
                snapshot = GraphSnapshot.model_validate(_json_object(selected_snapshot["payload_json"]))
                network_evidence.extend((selected_snapshot["snapshot_id"], item)
                    for item in snapshot.evidence if item.entity_id == entity_id)
            for index, (snapshot_id, item) in enumerate(
                    network_evidence[:config.RESOLUTION_MAX_EVIDENCE_PER_RECOMMENDATION], start=1):
                result.append(ResolutionEvidence(evidence_ref=f"RES-EV-{case_ref}-NET-{index:02d}",
                    source="fraud_network", summary=(f"Compatible network signal: {item.signal_type}; "
                        f"observed value {item.observed_value:g} in {item.window_days} day window."),
                    operational_run_id=run_id, case_ref=case_ref,
                    observed_at=item.as_of, window=f"{item.window_days}d",
                    metrics={"signal_type": item.signal_type, "observed_value": item.observed_value,
                        "window_days": item.window_days, "graph_version": item.graph_version,
                        "network_evidence_ref": _opaque_network_reference("NET-EV", item.evidence_id),
                        "network_snapshot_ref": _opaque_network_reference("NET-SNAPSHOT", snapshot_id),
                        "network_edge_refs": ",".join(_opaque_network_reference("NET-EDGE", ref)
                            for ref in item.evidence_refs[:20]),
                        "network_edge_ref_count": len(item.evidence_refs)},
                    limitations=["shared_relationship_does_not_verify_identity_or_fraud",
                        "network_association_is_not_independent_identity_verification"],
                    provenance="compatible_fraud_network_snapshot", component_version="fraud-network-v1"))
            states["fraud_network"] = {"status": "AVAILABLE" if network_snapshots else "UNAVAILABLE",
                "reason": None if network_snapshots else "no_compatible_fresh_snapshot",
                "selection_elapsed_ms": round((time.monotonic() - network_selection_started) * 1000, 3),
                **network_selection}
        else:
            states["fraud_network"] = {"status": "UNAVAILABLE", "reason": "feature_disabled"}
    except _OptionalSourceUnavailable:
        pass
    except Exception as exc:
        # Fail this optional source independently; preserve valid evidence from the other source.
        failure = {"status": "UNAVAILABLE", "reason": f"adapter_error_{type(exc).__name__.lower()}"}
        # Pydantic locations and error codes are structural diagnostics; omit all rejected
        # input values so the optional adapter can be diagnosed without leaking payloads.
        try:
            from pydantic import ValidationError
            if isinstance(exc, ValidationError):
                reason_codes = {"resolution text cannot contain email addresses": "email_like_value_rejected",
                    "resolution text cannot contain payment card numbers": "payment_card_like_value_rejected",
                    "resolution text cannot contain persistent identifiers": "persistent_identifier_rejected"}
                failure["validation_diagnostics"] = [{"loc": [str(part)[:80] for part in item.get("loc", ())],
                    "type": str(item.get("type", "unknown"))[:80],
                    "reason_code": reason_codes.get(str(item.get("ctx", {}).get("error", "")),
                        "validation_value_error")}
                    for item in exc.errors(include_input=False)[:12]]
        except Exception:
            pass
        states["fraud_network"] = failure
    return result, states


class _OptionalSourceUnavailable(RuntimeError):
    pass


def _select_relevant_dna_snapshots(engine, entity_id: str, as_of: datetime,
                                   compatible_lineages: set[tuple[str, str, str, str, str]],
                                   *, max_snapshots: int) -> tuple[list[dict], dict[str, Any]]:
    """Select all relevant snapshots or return an explicit limit state; never truncate evidence.

    Selection is bounded by entity, exact source lineage, supported feature versions/windows,
    strict as-of and mandatory freshness before applying the existing recommendation evidence cap.
    Snapshot IDs are deduplicated only exactly, so distinct event-time profiles remain visible.
    """
    table_name = "fraud_dna_profiles"
    empty_counts = {"entity_snapshot_count": 0, "strict_as_of_count": 0,
        "compatible_lineage_count": 0, "supported_version_count": 0,
        "supported_window_count": 0, "fresh_eligible_count": 0,
        "selected_snapshot_count": 0, "excluded_by_reason": {}}
    if table_name not in set(inspect(engine).get_table_names()) or not compatible_lineages:
        return [], empty_counts
    if not 1 <= max_snapshots <= 24:
        raise ValueError("resolution_dna_snapshot_bound_invalid")
    from fraudguard.fraud_dna import FEATURE_VERSION, PROFILE_VERSION, WINDOWS_DAYS

    table = Table(table_name, MetaData(), autoload_with=engine)
    base = table.c.entity_id == entity_id
    strict_as_of = and_(base, table.c.as_of < as_of.isoformat())
    lineage_clause = or_(*(and_(table.c.source_id == source_id,
        table.c.source_version == source_version,
        table.c.identifier_namespace == namespace,
        table.c.pseudonymization_version == pseudonymization,
        table.c.key_version == key_version)
        for source_id, source_version, namespace, pseudonymization, key_version in compatible_lineages))
    lineage_match = and_(strict_as_of, lineage_clause)
    version_match = and_(lineage_match, table.c.profile_version == PROFILE_VERSION,
                         table.c.feature_version == FEATURE_VERSION)
    window_match = and_(version_match, table.c.window_days.in_(WINDOWS_DAYS))
    freshness_cutoff = (as_of - timedelta(days=config.RESOLUTION_DNA_MAX_AGE_DAYS)).isoformat()
    fresh_match = and_(window_match, table.c.as_of >= freshness_cutoff)

    with engine.connect() as connection:
        def count(where):
            return int(connection.execute(select(func.count()).select_from(table).where(where)).scalar_one())
        entity_count = count(base)
        strict_count = count(strict_as_of)
        lineage_count = count(lineage_match)
        version_count = count(version_match)
        window_count = count(window_match)
        fresh_count = count(fresh_match)
        selected = [dict(row) for row in connection.execute(
            select(table).where(fresh_match).order_by(table.c.as_of.asc(), table.c.window_days.asc(),
                table.c.snapshot_id.asc()).limit(max_snapshots + 1)).mappings().all()]

    seen: set[str] = set()
    unique_rows = []
    for row in selected:
        if row["snapshot_id"] not in seen:
            unique_rows.append(row)
            seen.add(row["snapshot_id"])
    counts = {"entity_snapshot_count": entity_count, "strict_as_of_count": strict_count,
        "compatible_lineage_count": lineage_count, "supported_version_count": version_count,
        "supported_window_count": window_count, "fresh_eligible_count": fresh_count,
        "selected_snapshot_count": len(unique_rows),
        "excluded_by_reason": {
            "not_strictly_before_as_of": max(0, entity_count - strict_count),
            "incompatible_lineage": max(0, strict_count - lineage_count),
            "unsupported_profile_or_feature_version": max(0, lineage_count - version_count),
            "unsupported_window": max(0, version_count - window_count),
            "stale": max(0, window_count - fresh_count),
            "exact_duplicate_snapshot_id": max(0, len(selected) - len(unique_rows)),
        }}
    if fresh_count > max_snapshots or len(unique_rows) > max_snapshots:
        counts["limit_exceeded"] = True
        raise _DnaSnapshotLimit(counts)
    return unique_rows, counts


def _select_relevant_network_snapshots(engine, as_of: datetime,
        compatible_lineages: set[tuple[str, str, str, str, str]], *, max_snapshots: int) -> tuple[list[dict], dict]:
    """Select the latest compatible, fresh snapshot per window; never scan an unbounded payload set."""
    table_name = "fraud_network_snapshots"
    counts = {"eligible_before_freshness": 0, "fresh_window_count": 0,
        "selected_snapshot_count": 0, "excluded_stale": 0,
        "selection_version": "resolution-network-latest-window-v1"}
    if table_name not in set(inspect(engine).get_table_names()) or not compatible_lineages:
        return [], counts
    if max_snapshots != 4:
        raise ValueError("resolution_network_snapshot_bound_invalid")
    from fraudguard.fraud_network import FEATURE_VERSION, GRAPH_VERSION, WINDOWS_DAYS
    table = Table(table_name, MetaData(), autoload_with=engine)
    valid_clauses = [and_(table.c.source_id == source, table.c.source_version == version,
        table.c.identifier_namespace == namespace, table.c.pseudonymization_version == pseudonymization,
        table.c.key_version == key) for source, version, namespace, pseudonymization, key in compatible_lineages]
    strict_before = and_(table.c.as_of < as_of.isoformat(), or_(*valid_clauses),
        table.c.graph_version == GRAPH_VERSION, table.c.feature_version == FEATURE_VERSION,
        table.c.window_days.in_(WINDOWS_DAYS))
    with engine.connect() as connection:
        counts["eligible_before_freshness"] = int(connection.execute(
            select(func.count()).select_from(table).where(strict_before)).scalar_one())
        latest: dict[int, dict] = {}
        stale_by_window: set[int] = set()
        for days in WINDOWS_DAYS:
            latest_any = connection.execute(select(table).where(strict_before,
                table.c.window_days == days).order_by(table.c.as_of.desc(), table.c.snapshot_id.asc())
                .limit(1)).mappings().first()
            if latest_any is None:
                continue
            snapshot_time = _as_utc(latest_any["as_of"])
            if snapshot_time is None or (as_of - snapshot_time).total_seconds() > config.RESOLUTION_DNA_MAX_AGE_DAYS * 86400:
                stale_by_window.add(days)
                continue
            latest[days] = dict(latest_any)
    counts["fresh_window_count"] = len(latest)
    counts["selected_snapshot_count"] = len(latest)
    counts["excluded_stale"] = len(stale_by_window)
    selected = [latest[days] for days in sorted(latest)]
    return selected[:max_snapshots], counts


class _DnaSnapshotLimit(_OptionalSourceUnavailable):
    def __init__(self, counts: dict[str, Any]):
        super().__init__("dna_relevant_snapshot_limit_exceeded")
        self.counts = counts


def _experimental_row_count(engine, table_name: str, entity_id: str | None, as_of: datetime) -> int:
    if table_name not in set(inspect(engine).get_table_names()):
        return 0
    table = Table(table_name, MetaData(), autoload_with=engine)
    stmt = select(func.count()).select_from(table).where(table.c.as_of < as_of.isoformat())
    if table_name == "fraud_dna_profiles":
        stmt = stmt.where(table.c.entity_id == entity_id)
    valid_identity_pairs = ((table.c.identifier_namespace == "fraudguard_customer")
                            & (table.c.pseudonymization_version == "hmac_sha256_v1")) | (
                            (table.c.identifier_namespace == "synthetic_fraud_dna")
                            & (table.c.pseudonymization_version == "synthetic_sha256_v1"))
    stmt = stmt.where(valid_identity_pairs)
    with engine.connect() as connection:
        return int(connection.execute(stmt).scalar_one())


def _population_analysis(records, operational_run_id):
    from fraudguard.investigator_analytics import (get_common_rule_patterns, get_rule_cooccurrence,
        get_score_distribution)
    namespace = "resolution-" + hashlib.sha256(operational_run_id.encode()).hexdigest()[:16]
    frequency = get_common_rule_patterns(records, {}, None, top_k=20, namespace=namespace)
    cooccurrence = get_rule_cooccurrence(records, {}, min_cases=2, max_pairs=20, namespace=namespace)
    model_scores = get_score_distribution(records, "model_score", None, namespace)
    rule_scores = get_score_distribution(records, "rule_score", None, namespace)
    paired = [(row["model_score"], row["rule_score"]) for row in records
              if row["model_score"] is not None and row["rule_score"] is not None]
    differences = [abs(float(model)-float(rule)) for model, rule in paired]
    score_disagreement = {"paired_count": len(paired),
        "missing_pairs": len(records)-len(paired),
        "mean_absolute_difference": (sum(differences)/len(differences) if differences else None),
        "max_absolute_difference": (max(differences) if differences else None),
        "description": "descriptive model_score versus rule_score difference; not calibrated probability"}
    return {"case_count": len(records),
        "category_distribution": _counts(records, "category"),
        "priority_distribution": _counts(records, "priority"),
        "human_review_required": sum(row["human_review"] is True for row in records),
        "human_review_available": sum(row["human_review"] is not None for row in records),
        "rules": frequency.get("patterns", []), "rule_cooccurrence": cooccurrence.get("pairs", []),
        "model_score_distribution": model_scores.get("distribution"),
        "rule_score_distribution": rule_scores.get("distribution"),
        "score_disagreement": score_disagreement,
        "field_coverage": {key: sum(row.get(key) is not None for row in records)
                           for key in ("category", "priority", "model_score", "rule_score",
                                       "human_review", "transaction_count", "rules")},
        "rule_evidence_coverage": frequency.get("group_count"),
        "limitations": ["descriptive_association_only", "scores_are_not_calibrated_probabilities",
                        "no_causal_inference"]}


def _counts(rows, field):
    from collections import Counter
    counts = Counter(str(row[field]) if row[field] is not None else "UNAVAILABLE" for row in rows)
    return dict(sorted(counts.items()))


def _json_list(value):
    if isinstance(value, list):
        return value, True
    if not isinstance(value, str) or not value.strip():
        return [], False
    try:
        parsed = json.loads(value)
        return (parsed, True) if isinstance(parsed, list) else ([], False)
    except (TypeError, json.JSONDecodeError):
        return [], False


def _json_object(value):
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, json.JSONDecodeError):
        return {}


def _finite(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        return None
    return float(value)


def _as_utc(value):
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else value
    if not isinstance(parsed, datetime) or parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("resolution_timestamp_must_be_utc")
    return parsed.astimezone(timezone.utc)
