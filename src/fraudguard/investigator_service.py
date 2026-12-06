"""Servicio de aplicación del Investigator; API solo autentica y traduce estados HTTP."""
from __future__ import annotations

import hashlib
import hmac
import json
import uuid

from sqlalchemy import select
from sqlalchemy import MetaData, Table, inspect, desc

from fraudguard import config
from fraudguard.audit import AuditLog, casos, ejecuciones
from fraudguard.auth import Principal
from fraudguard.investigator import Investigator, OpenRouterToolPlanner, SENSITIVE
from fraudguard.investigator_store import InvestigatorAuditStore, make_engine, schema_available
from fraudguard.schemas import (InvestigationFinding, InvestigationRequest,
                                InvestigationCompareRequest, InvestigationUnifiedRequest,
                                InvestigationResponse,
                                SharedEntitiesResult)


class InvestigatorServiceError(RuntimeError):
    status_code = 503


class InvestigatorDisabled(InvestigatorServiceError):
    status_code = 404


class InvestigatorCredentialsMissing(InvestigatorServiceError):
    status_code = 503


class InvestigatorScopeNotFound(InvestigatorServiceError):
    status_code = 404


class InvestigatorSchemaUnavailable(InvestigatorServiceError):
    status_code = 503


class InvestigatorBudgetExceeded(InvestigatorServiceError):
    status_code = 503


def _json(value):
    if not value:
        return []
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return []


def _ordered_run_cases(audit: AuditLog, run_id: str) -> tuple[dict, list[dict]]:
    runs = audit.query(select(ejecuciones).where(ejecuciones.c.run_id == run_id))
    if not runs or runs[0].get("estado") != "completado":
        raise InvestigatorScopeNotFound("run_scope_not_found")
    rows = audit.query(select(casos).where(casos.c.run_id == run_id).order_by(casos.c.id.asc()))
    rank = {config.CAT_FRAUDE: 0, config.CAT_SEGUIMIENTO: 1, config.CAT_FP: 2}
    rows.sort(key=lambda item: (rank.get(item.get("categoria"), 99),
                                item.get("prioridad") != "Alta",
                                -(item.get("score_modelo") or 0), item.get("id", 0)))
    return runs[0], rows


def build_case_context(audit: AuditLog, run_id: str, case_ref: str) -> tuple[dict, str, dict]:
    """Resolve a public run-scoped alias; internal database case IDs never leave this function."""
    run_row, ordered = _ordered_run_cases(audit, run_id)
    selected = next((row for index, row in enumerate(ordered, start=1)
                     if f"CASE-{index:04d}" == case_ref), None)
    if selected is None:
        raise InvestigatorScopeNotFound("case_scope_not_found")
    row = selected
    case_alias = case_ref
    entity_alias = "ENTITY-0001"
    rule_catalog = config.rules().get("reglas", {})
    evidence = []
    for index, finding in enumerate(_json(row.get("hallazgos"))[:20], start=1):
        if isinstance(finding, dict):
            evidence.append({"evidence_ref": f"CASE-EV-{index:04d}", "source": "case",
                             "rule": str(finding.get("regla_id", ""))[:16],
                             "summary": str(finding.get("nombre", ""))[:160],
                             "meaning": str(rule_catalog.get(str(finding.get("regla_id", "")), {}).get("nombre", ""))[:160],
                             "value": SENSITIVE.sub("[redacted]", str(finding.get("evidencia", "")))[:240]})
    summary = {"status": "AVAILABLE", "case_ref": case_alias,
               "category": str(row.get("categoria", "")),
               "confidence": row.get("confianza"), "human_review": bool(row.get("escalado_humano")),
               "rule_score": row.get("score_reglas"), "transaction_count": row.get("n_tx"),
               "total_amount": row.get("monto_total"),
               "evidence_refs": ["CASE-EV-0000", *[item["evidence_ref"] for item in evidence]]}
    context = {"case_alias": case_alias, "target_entity_alias": entity_alias,
        "entity_aliases": [], "tools": {
        "get_case": summary,
        "get_case_evidence": {"status": "AVAILABLE", "items": evidence,
                              "evidence_refs": [item["evidence_ref"] for item in evidence]},
        "get_data_availability": {"status": "AVAILABLE", "case_evidence": "AVAILABLE" if evidence else "NO_FINDINGS",
                                  "fraud_dna": "SOURCE_UNAVAILABLE",
                                  "fraud_network": "SOURCE_UNAVAILABLE",
                                  "fraud_memory": "SOURCE_UNAVAILABLE", "evidence_refs": []},
    }, "availability_reasons": {
        "case_evidence": None if evidence else "no_rule_findings_in_case",
        "fraud_dna": "feature_disabled" if not config.DNA_ENABLED else "no_compatible_historical_profile",
        "fraud_network": "feature_disabled" if not config.NETWORK_ENABLED else "no_compatible_temporal_snapshot",
        "fraud_memory": "feature_disabled" if not config.RAG_ENABLED else "no_authorized_documents_before_as_of_date",
    }}
    catalog = {item["evidence_ref"]: item for item in evidence}
    catalog["CASE-EV-0000"] = {"source": "case", "summary": "Resumen determinista del caso",
        "rule": "case_summary", "category": summary["category"],
        "confidence": summary["confidence"], "human_review": summary["human_review"],
        "rule_score": summary["rule_score"], "transaction_count": summary["transaction_count"],
        "total_amount": summary["total_amount"]}
    as_of = run_row.get("inicio")
    entity_id = row.get("cliente_id")
    eligible_lineages = _event_lineages(audit.engine, entity_id)
    if config.DNA_ENABLED and as_of:
        dna_rows = _snapshot_rows(audit.engine, "fraud_dna_profiles", entity_id, as_of)
        dna_lineage = None
        profiles = {}
        for index, dna_row in enumerate(dna_rows, start=1):
            row_lineage = (dna_row["source_id"], dna_row["source_version"],
                           dna_row["identifier_namespace"], dna_row["pseudonymization_version"],
                           dna_row["key_version"])
            if row_lineage not in eligible_lineages:
                continue
            if dna_lineage is None:
                dna_lineage = row_lineage
            if row_lineage != dna_lineage:
                continue
            payload = _json(dna_row["payload_json"])
            payload = payload if isinstance(payload, dict) else {}
            window = payload.get("window", {}) if isinstance(payload, dict) else {}
            assessment = payload.get("assessment", {}) if isinstance(payload, dict) else {}
            reference = f"DNA-EV-{index:04d}"
            profiles[str(dna_row["window_days"])] = {"status": "AVAILABLE",
                "profile_state": assessment.get("profile_state", {}).get("state"),
                "as_of": dna_row["as_of"], "window_days": dna_row["window_days"],
                "observations": dna_row["n_observations"],
                "amount": window.get("amount"), "daily_frequency": window.get("daily_frequency"),
                "recent_frequency_per_day": window.get("recent_frequency_per_day"),
                "prior_frequency_per_day": window.get("prior_frequency_per_day"),
                "frequency_change_ratio": window.get("frequency_change_ratio"),
                "amount_change_ratio": window.get("amount_change_ratio"),
                "product_mix_total_variation": window.get("product_mix_total_variation"),
                "novelty": payload.get("novelty", {}), "evidence_refs": [reference]}
            catalog[reference] = {"source": "fraud_dna",
                "summary": f"Perfil Fraud DNA existente en ventana de {dna_row['window_days']} días",
                "profile_state": assessment.get("profile_state", {}).get("state"),
                "window_days": int(dna_row["window_days"]),
                "as_of": str(dna_row["as_of"]),
                "observations": int(dna_row["n_observations"]),
                **{key: value for key, value in window.items()
                   if key in {"amount_median", "amount_mad", "amount_iqr", "daily_frequency_median",
                              "frequency_change_ratio", "amount_change_ratio",
                              "product_mix_total_variation"}
                   and isinstance(value, (str, int, float, bool, type(None)))}}
        if profiles:
            profiles["changes"] = {"status": "AVAILABLE",
                "windows": {days: {key: profile.get(key) for key in (
                    "frequency_change_ratio", "amount_change_ratio", "product_mix_total_variation")}
                    for days, profile in profiles.items() if days.isdigit()},
                "evidence_refs": sorted({ref for profile in profiles.values()
                                         for ref in profile.get("evidence_refs", [])})}
            context["dna_profiles"] = {entity_alias: profiles}
            context["entity_aliases"].append(entity_alias)
            context["tools"]["get_behavior_profile"] = profiles.get("30", next(iter(profiles.values())))
            context["tools"]["get_behavior_changes"] = profiles["changes"]
            context["tools"]["get_data_availability"]["fraud_dna"] = "AVAILABLE"
            context["availability_reasons"]["fraud_dna"] = None
    if config.NETWORK_ENABLED and as_of:
        context["network"] = _network_context(audit.engine, entity_id, as_of, entity_alias,
                                              eligible_lineages)
        if context["network"].get("snapshots"):
            catalog.update(context["network"].get("network_evidence_catalog", {}))
            context["entity_aliases"].extend(context["network"].get("allowed_aliases", []))
            context["tools"]["get_data_availability"]["fraud_network"] = "AVAILABLE"
            context["availability_reasons"]["fraud_network"] = None
            context["tools"].update({name: {"status": "AVAILABLE", "evidence_refs": []} for name in (
                "get_network_metrics", "get_shared_entities", "get_entity_neighborhood",
                "get_community", "find_relationship_path")})
    if config.RAG_ENABLED and config.RAG_DATABASE_URL:
        try:
            from fraudguard.fraud_memory_runtime import get_retriever
            sources = get_retriever().store.list_chunks(sources=list(config.RAG_ALLOWED_SOURCES),
                as_of=__import__("datetime").date.fromisoformat(as_of[:10]) if as_of else None)
            if sources:
                context["tools"]["get_data_availability"]["fraud_memory"] = "AVAILABLE"
                context["availability_reasons"]["fraud_memory"] = None
        except Exception:
            context["availability_reasons"]["fraud_memory"] = "retriever_unavailable"
        except Exception:
            pass
    return context, case_alias, catalog


def build_compare_case_context(audit: AuditLog, run_id: str,
                               case_refs: list[str]) -> tuple[dict, str, dict]:
    """Resolve aliases against one completed run and prepare sanitized, read-only MCP inputs."""
    from fraudguard.investigator_compare import case_evidence_ref, compare_case_records, comparison_facts
    if not 2 <= len(case_refs) <= config.INVESTIGATOR_MAX_COMPARE_CASES \
            or len(set(case_refs)) != len(case_refs):
        raise InvestigatorScopeNotFound("case_selection_invalid")
    run_row, ordered = _ordered_run_cases(audit, run_id)
    aliases = [f"CASE-{index:04d}" for index in range(1, len(ordered) + 1)]
    by_alias = dict(zip(aliases, ordered))
    if any(alias not in by_alias for alias in case_refs):
        raise InvestigatorScopeNotFound("case_scope_not_found")
    records = []
    for alias in case_refs:
        row = by_alias[alias]
        raw_findings = _json(row.get("hallazgos"))
        rules = []
        for item in raw_findings[:20]:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("regla_id") or "")[:16]
            rules.append({"rule_id": rule_id,
                "name": str(item.get("nombre") or "")[:120],
                "meaning": str(config.rules().get("reglas", {}).get(rule_id, {}).get("nombre", ""))[:160],
                "evidence": SENSITIVE.sub("[redacted]", str(item.get("evidencia") or ""))[:160]})
        missing = [name for name, value in (
            ("model_score", row.get("score_modelo")), ("rule_score", row.get("score_reglas")),
            ("transaction_count", row.get("n_tx")), ("priority", row.get("prioridad"))) if value is None]
        records.append({"case_ref": alias, "category": str(row.get("categoria") or "") or None,
            "priority": str(row.get("prioridad") or "") or None,
            "model_score": _finite_number(row.get("score_modelo")),
            "rule_score": _finite_number(row.get("score_reglas")),
            "transaction_count": _finite_number(row.get("n_tx")),
            "human_review": bool(row.get("escalado_humano")), "rules": rules,
            "missing_fields": missing})
    comparison = compare_case_records(records, case_refs)
    aggregate_facts = comparison_facts(comparison)
    catalog: dict[str, dict] = {}
    for index, record in enumerate(records):
        ref = case_evidence_ref(record["case_ref"])
        rule_text = "; ".join(f"{r['rule_id']} {r['name']}: {r['evidence']}".strip()
                               for r in record["rules"] if r["rule_id"])
        catalog[ref] = {"source": "case",
            "summary": (f"{record['case_ref']}: categoría {record['category'] or 'no disponible'}, "
                        f"prioridad {record['priority'] or 'no disponible'}; reglas: "
                        f"{rule_text or 'sin reglas registradas'}")[:500],
            "case_ref": record["case_ref"], "category": record["category"],
            "priority": record["priority"], "model_score": record["model_score"],
            "rule_score": record["rule_score"], "transaction_count": record["transaction_count"],
            "human_review": record["human_review"], "rules": rule_text[:350],
            "rule_count": len(record["rules"]), "source_kind": "persisted_case_comparison"}
    if records:
        catalog[case_evidence_ref(records[0]["case_ref"])].update(aggregate_facts)
    context = {"case_alias": case_refs[0], "case_aliases": list(case_refs),
        "target_entity_alias": "", "entity_aliases": [], "case_records": records,
        "run_as_of": run_row.get("inicio"),
        "comparison": comparison,
        "tools": {
            "get_selected_case_summaries": {"status": "AVAILABLE",
                "case_refs": list(case_refs), "evidence_refs": list(comparison["evidence_refs"])},
            "compare_selected_cases": comparison,
            "get_selected_case_evidence": {"status": "AVAILABLE",
                "case_refs": list(case_refs), "evidence_refs": list(comparison["evidence_refs"])},
        }}
    return context, case_refs[0], catalog


def build_execution_context(audit: AuditLog, run_id: str,
                            exclude_case_refs: list[str] | None = None) -> tuple[dict, str, dict]:
    """Create compact run-level evidence while retaining sanitized details only for MCP reads."""
    from fraudguard.investigator_compare import case_evidence_ref, summarize_execution_records
    run_row, ordered = _ordered_run_cases(audit, run_id)
    if len(ordered) > 5000:
        raise InvestigatorScopeNotFound("execution_case_limit_exceeded")
    all_aliases = {f"CASE-{index:04d}" for index in range(1, len(ordered) + 1)}
    excluded = set(exclude_case_refs or [])
    if not excluded <= all_aliases or len(excluded) > 20:
        raise InvestigatorScopeNotFound("case_scope_not_found")
    if len(excluded) == len(all_aliases):
        raise InvestigatorScopeNotFound("case_selection_empty")
    rule_catalog = config.rules().get("reglas", {})
    records = []
    for index, row in enumerate(ordered, start=1):
        alias = f"CASE-{index:04d}"
        rules = []
        for item in _json(row.get("hallazgos"))[:20]:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("regla_id") or "")[:16]
            if not rule_id:
                continue
            name = str(item.get("nombre") or "")[:120]
            definition = rule_catalog.get(rule_id, {}).get("nombre", "")
            rules.append({"rule_id": rule_id, "name": name or str(definition)[:120],
                          "meaning": str(definition)[:160],
                          "evidence": SENSITIVE.sub("[redacted]", str(item.get("evidencia") or ""))[:160]})
        missing = [name for name, value in (
            ("model_score", row.get("score_modelo")), ("rule_score", row.get("score_reglas")),
            ("transaction_count", row.get("n_tx")), ("priority", row.get("prioridad"))) if value is None]
        records.append({"case_ref": alias, "category": str(row.get("categoria") or "") or None,
            "priority": str(row.get("prioridad") or "") or None,
            "model_score": _finite_number(row.get("score_modelo")),
            "rule_score": _finite_number(row.get("score_reglas")),
            "transaction_count": _finite_number(row.get("n_tx")),
            "human_review": bool(row.get("escalado_humano")), "rules": rules,
            "missing_fields": missing})
    aggregate = summarize_execution_records(records)
    if excluded:
        records = [row for row in records if row["case_ref"] not in excluded]
        aggregate = summarize_execution_records(records)
    ref = "RUN-EV-AGG-0001"
    context = {"case_alias": "RUN-EXECUTION", "case_aliases": [],
        "execution_scope": True, "case_records": records, "execution_summary": aggregate,
        "run_as_of": run_row.get("inicio"), "target_entity_alias": "", "entity_aliases": [],
        "tools": {"get_execution_summary": aggregate,
                  "get_execution_case_details": {"status": "AVAILABLE", "evidence_refs": []}}}
    facts = {"case_count": aggregate["case_count"],
        "category_distribution": json.dumps(aggregate["category_distribution"], ensure_ascii=False, sort_keys=True),
        "priority_distribution": json.dumps(aggregate["priority_distribution"], ensure_ascii=False, sort_keys=True),
        "rule_frequency": json.dumps([{k: x[k] for k in ("rule_id", "name", "count")}
            for x in aggregate["rule_frequency"]], ensure_ascii=False),
        "score_minimum": aggregate["score_distribution"]["minimum"],
        "score_median": aggregate["score_distribution"]["median"],
        "score_mean": aggregate["score_distribution"]["mean"],
        "score_maximum": aggregate["score_distribution"]["maximum"],
        "human_review_required": aggregate["human_review"]["required"],
        "human_review_percentage": aggregate["human_review"]["percentage"],
        "transaction_count_sum": aggregate["transaction_count"]["sum"]}
    catalog = {ref: {"source": "case",
        "summary": "Agregaciones deterministas de la ejecución completa", **facts}}
    for record in records:
        evidence_ref = case_evidence_ref(record["case_ref"])
        rule_text = "; ".join(f"{rule['rule_id']} {rule['meaning'] or rule['name']}: {rule['evidence']}"
                               for rule in record["rules"])
        catalog[evidence_ref] = {"source": "case", "summary":
            f"{record['case_ref']}: categoría {record['category'] or 'no disponible'}; {rule_text or 'sin reglas'}",
            "case_ref": record["case_ref"], "rules": rule_text[:350],
            "category": record["category"], "priority": record["priority"],
            "model_score": record["model_score"], "rule_score": record["rule_score"],
            "transaction_count": record["transaction_count"], "human_review": record["human_review"]}
    return context, "RUN-EXECUTION", catalog


def _finite_number(value):
    import math
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        return None
    return value


def _snapshot_rows(engine, table_name: str, entity_id: str, as_of: str) -> list[dict]:
    if not entity_id or table_name not in set(inspect(engine).get_table_names()):
        return []
    table = Table(table_name, MetaData(), autoload_with=engine)
    # Snapshots strictly before the run prevent same-time/future leakage.
    statement = select(table).where(table.c.as_of < as_of)
    valid_identity_pairs = ((table.c.identifier_namespace == "fraudguard_customer")
                            & (table.c.pseudonymization_version == "hmac_sha256_v1")) | (
                            (table.c.identifier_namespace == "synthetic_fraud_dna")
                            & (table.c.pseudonymization_version == "synthetic_sha256_v1"))
    if table_name == "fraud_dna_profiles":
        statement = statement.where(table.c.entity_id == entity_id, valid_identity_pairs)
    else:
        statement = statement.where(valid_identity_pairs)
    with engine.connect() as connection:
        return [dict(row) for row in connection.execute(
            statement.order_by(desc(table.c.as_of)).limit(20)).mappings().all()]


def _event_lineages(engine, entity_id: str) -> set[tuple[str, str, str, str, str]]:
    """Use the persisted event stream as the source/namespace/key compatibility anchor."""
    if not entity_id or "fraud_dna_events" not in set(inspect(engine).get_table_names()):
        return set()
    table = Table("fraud_dna_events", MetaData(), autoload_with=engine)
    statement = select(table.c.source_id, table.c.source_version, table.c.identifier_namespace,
                       table.c.pseudonymization_version, table.c.key_version).where(
        table.c.entity_id == entity_id)
    with engine.connect() as connection:
        return {tuple(row) for row in connection.execute(statement).all()}


def _network_context(engine, target_entity_id: str, as_of: str, target_alias: str,
                     eligible_lineages: set[tuple[str, str, str, str, str]] | None = None) -> dict:
    """Load only existing as-of snapshots and preauthorize the target's depth-two ego network."""
    from fraudguard.schemas import GraphSnapshot
    from fraudguard.fraud_network import get_neighbors
    rows = _snapshot_rows(engine, "fraud_network_snapshots", target_entity_id, as_of)
    snapshots: dict[str, dict] = {}
    alias_to_entity = {target_alias: target_entity_id, "CASE-0001": target_entity_id}
    entity_alias_by_id = {target_entity_id: target_alias}
    node_to_alias: dict[str, str] = {}
    edge_to_ref: dict[str, str] = {}
    node_evidence_refs: dict[str, list[str]] = {}
    allowed: set[str] = {target_alias}
    next_entity, next_artifact, next_edge = 2, 1, 1
    lineage = None
    for row in rows:
        raw = _json(row["payload_json"])
        snapshot = GraphSnapshot.model_validate(raw)
        row_lineage = (row["source_id"], row["source_version"], row["identifier_namespace"],
                       row["pseudonymization_version"], row["key_version"])
        snapshot_lineage = (snapshot.source_id, snapshot.source_version, snapshot.identifier_namespace,
                            snapshot.pseudonymization_version, snapshot.key_version)
        valid_identity = ((snapshot.identifier_namespace == "fraudguard_customer"
                           and snapshot.pseudonymization_version == "hmac_sha256_v1")
                          or (snapshot.identifier_namespace == "synthetic_fraud_dna"
                              and snapshot.pseudonymization_version == "synthetic_sha256_v1"))
        if (row_lineage != snapshot_lineage or not valid_identity
                or (eligible_lineages is not None and row_lineage not in eligible_lineages)):
            continue
        if lineage is None:
            lineage = row_lineage
        if row_lineage != lineage:
            continue
        neighborhood = get_neighbors(snapshot, target_entity_id, 2)
        in_scope = set(neighborhood.node_ids)
        if not in_scope:
            continue
        for node in snapshot.nodes:
            if node.node_id not in in_scope:
                continue
            if node.node_type == "CUSTOMER":
                entity = node.node_id.split(":", 2)[-1]
                alias = entity_alias_by_id.get(entity)
                if alias is None:
                    alias = f"ENTITY-{next_entity:04d}"; next_entity += 1
                    entity_alias_by_id[entity] = alias
                    alias_to_entity[alias] = entity
                    allowed.add(alias)
            else:
                alias = node_to_alias.get(node.node_id)
                if alias is None:
                    alias = f"ARTIFACT-{next_artifact:04d}"; next_artifact += 1
                allowed.add(alias)
            node_to_alias[node.node_id] = alias
        edge_ids = set(neighborhood.edge_ids)
        for edge in snapshot.edges:
            if edge.edge_id in edge_ids and edge.edge_id not in edge_to_ref:
                edge_to_ref[edge.edge_id] = f"NET-EV-{next_edge:04d}"; next_edge += 1
            if edge.edge_id in edge_ids:
                ref = edge_to_ref[edge.edge_id]
                node_evidence_refs.setdefault(edge.source, []).append(ref)
                node_evidence_refs.setdefault(edge.target, []).append(ref)
        if str(row["window_days"]) not in snapshots:
            snapshots[str(row["window_days"])] = snapshot.model_dump(mode="json")
    evidence_by_alias = {alias: sorted(set(node_evidence_refs.get(node_id, [])))
                         for node_id, alias in node_to_alias.items()}
    network_evidence_catalog: dict[str, dict] = {}
    from fraudguard.schemas import GraphSnapshot
    for window, raw_snapshot in snapshots.items():
        snapshot = GraphSnapshot.model_validate(raw_snapshot)
        node_types = {node.node_id: node.node_type for node in snapshot.nodes}
        for edge in snapshot.edges:
            evidence_ref = edge_to_ref.get(edge.edge_id)
            customer_alias = node_to_alias.get(edge.source)
            artifact_alias = node_to_alias.get(edge.target)
            if not evidence_ref or not customer_alias or not artifact_alias:
                continue
            network_evidence_catalog.setdefault(evidence_ref, {
                "source": "fraud_network",
                "summary": ("Relación observada de uso de dispositivo compartido" if edge.relation ==
                            "CUSTOMER_USES_DEVICE" else "Relación observada de uso de tarjeta compartida"),
                "entity_alias": customer_alias, "artifact_alias": artifact_alias,
                "artifact_type": node_types.get(edge.target), "relation": edge.relation,
                "event_count": int(edge.event_count), "window_days": int(window),
                "as_of": snapshot.as_of.isoformat(),
                "first_seen_at": edge.first_seen_at.isoformat(),
                "last_seen_at": edge.last_seen_at.isoformat(),
                "limitation": "Relación observada en la fuente; no verifica identidad ni indica fraude."})
    target_refs = evidence_by_alias.get(target_alias, [])
    return {"snapshots": snapshots, "alias_to_entity": alias_to_entity,
            "entity_alias_by_id": entity_alias_by_id, "node_to_alias": node_to_alias,
            "edge_to_ref": edge_to_ref, "node_evidence_refs": node_evidence_refs,
            "metric_evidence_refs": evidence_by_alias,
            "shared_evidence_refs": evidence_by_alias,
            "community_evidence_refs": evidence_by_alias,
            "network_evidence_catalog": network_evidence_catalog,
            "target_alias": target_alias, "allowed_aliases": sorted(allowed)}


def _question_tool(question: str, tools: list[dict]) -> str | None:
    """Conservative intent mapping used only for deterministic recovery, never tool selection."""
    text = question.casefold()
    full_run_phrases = ("ejecución completa", "ejecucion completa", "toda la ejecución",
        "toda la ejecucion", "reglas más frecuentes", "reglas mas frecuentes",
        "carga de revisión", "carga de revision", "distribución de scores",
        "distribucion de scores", "en esta ejecución", "en esta ejecucion",
        "across the full run", "whole execution")
    if any(phrase in text for phrase in full_run_phrases) and any(
            item.get("tool") == "get_execution_summary" for item in tools):
        return "get_execution_summary"
    comparison_phrases = ("casos seleccionados", "casos seleccionad", "casos en común", "casos en comun",
        "entre estos casos", "entre los casos", "comparar casos", "compara los casos", "comparación de casos",
        "comparacion de casos", "diferencias entre", "qué reglas tienen en común", "que reglas tienen en comun",
        "diferencias relevantes", "scores más altos", "scores mas altos", "score más alto", "score mas alto",
        "porcentaje requiere revisión", "porcentaje requiere revision", "porcentaje de casos",
        "revisión humana", "revision humana", "atención prioritaria", "atencion prioritaria",
        "evidencia respalda", "evidence supports their classifications",
        "which rules are common", "compare these cases", "differences between the cases", "highest scores")
    if any(phrase in text for phrase in comparison_phrases):
        return "compare_selected_cases" if any(
            item.get("tool") == "compare_selected_cases" for item in tools) else None
    intents = [
        ("get_shared_entities", ("dispositivo", "tarjeta", "comparte", "compartid", "entidades vinculadas",
                                  "shared device", "shared card", "devices shared", "cards shared",
                                  "shared with other entities")),
        ("get_behavior_changes", ("cambio conductual", "cambios conductuales", "cambio de comportamiento",
                                   "behavioral changes", "behavior changes")),
        ("get_behavior_profile", ("perfil conductual", "perfil de comportamiento", "historial conductual",
                                   "behavioral profile", "behavior profile")),
        ("get_case_evidence", ("evidencia del caso", "reglas activadas", "reglas de negocio",
                                "reglas que activo", "reglas que activó", "reglas que se activaron",
                                "qué reglas", "que reglas", "hallazgos del caso", "significan",
                                "significado de las reglas", "recorded evidence", "case evidence",
                                "activated rules")),
        ("get_case", ("resumen del caso", "categoría del caso", "estado de revisión", "summarize this case",
                       "case category", "review status")),
        ("search_fraud_memory", ("política", "regla r", "documentación", "fraud memory", "policy", "rule r")),
        ("get_data_availability", ("fuentes disponibles", "disponibilidad de datos", "available data sources")),
    ]
    matches = [tool for tool, phrases in intents if any(phrase in text for phrase in phrases)]
    if len(matches) != 1:
        return None
    return matches[0] if any(item.get("tool") == matches[0] for item in tools) else None


def render_investigation_result(result: dict, context: dict, catalog: dict,
                                question: str = "") -> tuple[str, str, list[dict]]:
    """Render only locally verified facts from tool outputs and a source-specific evidence catalog."""
    insufficient = ("INSUFFICIENT",
        "La información disponible no permite responder con evidencia verificada.", [])
    if result.get("status") != "EVIDENCE_BACKED":
        # No recovery after scope/security rejection or invented/unverified references.
        blocked = set(result.get("limitations", [])) & {
            "invalid_or_unverified_final_response", "tool_scope_violation", "unauthorized_tool_attempt",
            "unexpected_arguments", "out_of_scope_arguments", "unverified_evidence_reference"}
        if blocked:
            return insufficient
        relevant_tool = _question_tool(question, result.get("consulted_tools", []))
        if not relevant_tool:
            return insufficient
        relevant_result = next((item.get("result") for item in reversed(result.get("consulted_tools", []))
                                if item.get("tool") == relevant_tool and isinstance(item.get("result"), dict)), None)
        if not relevant_result or relevant_result.get("status") not in {"AVAILABLE", "COMPLETE"}:
            return insufficient
        verified_refs = relevant_result.get("evidence_refs", [])
        if (not verified_refs or len(verified_refs) != len(set(verified_refs))
                or not set(verified_refs) <= set(catalog)):
            return insufficient
        result = {**result, "status": "EVIDENCE_BACKED", "findings": verified_refs}
    compare_aliases = context.get("case_aliases", [])
    comparison_result = None
    if compare_aliases:
        compare_tool = next((item for item in reversed(result.get("consulted_tools", []))
            if item.get("tool") == "compare_selected_cases" and isinstance(item.get("result"), dict)), None)
        comparison_result = compare_tool.get("result") if compare_tool else None
        expected_refs = [f"CMP-EV-{alias}" for alias in compare_aliases]
        if (not isinstance(comparison_result, dict) or comparison_result.get("status") != "AVAILABLE"
                or comparison_result.get("case_count") != len(compare_aliases)
                or comparison_result.get("evidence_refs") != expected_refs
                or not set(expected_refs) <= set(catalog)):
            return insufficient
        # A complete, server-side deterministic aggregate is required for a compare answer.
        # The model cannot narrow the selected set or supply aggregate values itself.
        result = {**result, "status": "EVIDENCE_BACKED", "findings": expected_refs}
    selected = result.get("findings", [])
    if not selected or len(selected) != len(set(selected)):
        return insufficient
    tool_outputs = result.get("consulted_tools", [])
    catalog = dict(catalog)
    # RAG refs are accepted only when backed by a consulted result whose ID and content hash agree.
    from fraudguard.fraud_memory import RetrievedChunk, evidence_ref as rag_evidence_ref
    for item in tool_outputs:
        if item.get("tool") != "search_fraud_memory" or not isinstance(item.get("result"), dict):
            continue
        for raw in item["result"].get("results", []):
            try:
                chunk = RetrievedChunk.model_validate(raw)
            except Exception:
                continue
            if (chunk.evidence_ref != rag_evidence_ref(chunk.chunk_id)
                    or hashlib.sha256(chunk.content.encode("utf-8")).hexdigest() != chunk.content_hash
                    or chunk.source not in config.RAG_ALLOWED_SOURCES
                    and not any(chunk.source.startswith(source) for source in config.RAG_ALLOWED_SOURCES)):
                continue
            catalog[chunk.evidence_ref] = {"source": "fraud_memory", "summary": chunk.content,
                "document_id": chunk.document_id, "document_source": chunk.source,
                "source_version": chunk.source_version, "document_type": chunk.document_type,
                "provenance": chunk.provenance, "content_hash": chunk.content_hash,
                "score": chunk.score, "valid_from": chunk.valid_from.isoformat() if chunk.valid_from else None,
                "valid_to": chunk.valid_to.isoformat() if chunk.valid_to else None}
    observed_refs = {ref for item in tool_outputs if isinstance(item, dict)
                     and isinstance(item.get("result"), dict)
                     for ref in item["result"].get("evidence_refs", []) if isinstance(ref, str)}
    if not set(selected) <= observed_refs or not set(selected) <= set(catalog):
        return insufficient

    execution_tool = next((item for item in reversed(tool_outputs)
        if item.get("tool") == "get_execution_summary" and isinstance(item.get("result"), dict)
        and item["result"].get("status") == "AVAILABLE"), None)
    if execution_tool:
        aggregate = execution_tool["result"]
        aggregate_ref = "RUN-EV-AGG-0001"
        if aggregate.get("evidence_refs") != [aggregate_ref] or aggregate_ref not in catalog:
            return insufficient
        if aggregate_ref not in selected:
            return insufficient
        score = aggregate.get("score_distribution", {})
        human_review = aggregate.get("human_review", {})
        categories = aggregate.get("category_distribution", {})
        priorities = aggregate.get("priority_distribution", {})
        frequent = aggregate.get("rule_frequency", [])[:5]
        frequent_text = ", ".join(f"{rule.get('rule_id')} ({rule.get('count')})" for rule in frequent)
        response = (f"Ejecución completa: {aggregate.get('case_count')} casos persistidos. "
            f"Reglas más frecuentes: {frequent_text or 'sin reglas registradas'}. "
            f"Prioridades: {', '.join(f'{key}: {value}' for key, value in priorities.items()) or 'no disponible'}. "
            f"Categorías: {', '.join(f'{key}: {value}' for key, value in categories.items()) or 'no disponible'}. "
            f"Scores del modelo: mínimo {score.get('minimum')}, mediana {score.get('median')}, "
            f"máximo {score.get('maximum')}. Revisión humana requerida: {human_review.get('required')} casos "
            f"({human_review.get('percentage'):.1f}%)." if isinstance(human_review.get("percentage"), (int, float))
            else f"Ejecución completa: {aggregate.get('case_count')} casos. "
                 "Las métricas de revisión humana no están disponibles.")
        facts = {key: value for key, value in catalog[aggregate_ref].items()
                 if key not in {"source", "summary"} and isinstance(value, (str, int, float, bool, type(None)))}
        finding = InvestigationFinding(evidence_ref=aggregate_ref, source="case",
            summary="Agregación determinista calculada sobre todos los casos persistidos de esta ejecución.",
            facts=facts).model_dump()
        partial = bool(aggregate.get("missing_fields"))
        return ("PARTIAL" if partial else "ANSWERED", response[:1200], [finding])

    is_rule_explanation = any(token in question.casefold() for token in ("regla", "rule"))
    if is_rule_explanation:
        evidence_tool = next((item for item in reversed(tool_outputs)
            if item.get("tool") == "get_case_evidence" and isinstance(item.get("result"), dict)
            and item["result"].get("status") == "AVAILABLE"), None)
        if evidence_tool:
            evidence_refs = evidence_tool["result"].get("evidence_refs", [])
            if not evidence_refs or not set(evidence_refs) <= observed_refs or not set(evidence_refs) <= set(catalog):
                return insufficient
            selected = evidence_refs

    findings: list[dict] = []
    network_outputs = []
    for item in tool_outputs:
        if item.get("tool") != "get_shared_entities" or not isinstance(item.get("result"), dict):
            continue
        try:
            network_outputs.append(SharedEntitiesResult.model_validate(item["result"]))
        except Exception:  # malformed tool output cannot become a claim
            continue

    network_selected = {ref for ref in selected if catalog[ref].get("source") == "fraud_network"}
    shared_answer = None
    shared_refs_used: set[str] = set()
    if network_selected:
        for shared in network_outputs:
            if (shared.status != "AVAILABLE" or not shared.source_complete or not shared.relations
                    or not set(shared.evidence_refs) <= observed_refs
                    or not set(shared.evidence_refs) <= set(catalog)
                    or not (network_selected & set(shared.evidence_refs))):
                continue
            relation_findings = []
            for relation in shared.relations:
                related_aliases = sorted({link.entity_alias for link in relation.related_entities})
                relation_refs = sorted({ref for link in relation.related_entities
                                        for ref in link.evidence_refs})
                if (not related_aliases or not set(relation_refs) <= observed_refs
                        or not set(relation_refs) <= set(catalog)):
                    continue
                # Check the reference catalog agrees with the tool's typed relationship.
                if any(catalog[ref].get("artifact_alias") != relation.artifact_alias
                       or catalog[ref].get("artifact_type") != relation.artifact_type
                       for ref in relation_refs):
                    return insufficient
                relation_findings.append(InvestigationFinding(
                    evidence_ref=relation_refs[0], source="fraud_network",
                    summary=(f"La entidad {shared.target_alias} comparte {relation.artifact_type.lower()} "
                             f"{relation.artifact_alias} con {len(related_aliases)} entidad(es) adicional(es)."),
                    facts={"artifact_type": relation.artifact_type,
                           "artifact_alias": relation.artifact_alias,
                           "related_entity_aliases": ",".join(related_aliases),
                           "related_entity_count_for_artifact": len(related_aliases),
                           "related_entity_count_total": shared.related_entity_count,
                           "device_related_entity_count": shared.device_related_entity_count,
                           "card_related_entity_count": shared.card_related_entity_count,
                           "window_days": shared.window_days,
                           "as_of": shared.as_of.isoformat() if shared.as_of else None,
                           "supporting_evidence_refs": ",".join(relation_refs),
                           "interpretation": "relación descriptiva; no concluye fraude"}).model_dump())
            if len(relation_findings) != len(shared.relations):
                continue
            findings.extend(relation_findings)
            shared_refs_used = set(shared.evidence_refs)
            shared_answer = (f"En la ventana de {shared.window_days} días al {shared.as_of.isoformat()}, "
                f"el snapshot completo muestra {shared.related_entity_count} entidades adicionales únicas "
                f"(excluye a {shared.target_alias}): {shared.device_related_entity_count} vinculadas por "
                f"dispositivo y {shared.card_related_entity_count} por tarjeta. Los atributos compartidos "
                "son descriptivos y no constituyen una conclusión de fraude.")
            break
        if shared_answer is None:
            return insufficient
        # The model must select at least one verified reference from the queried tool.
        # The local renderer derives the complete count from the full, validated MCP result.
        if not network_selected <= shared_refs_used:
            return insufficient

    for ref in selected:
        entry = catalog[ref]
        if entry.get("source") == "fraud_network":
            if not network_selected:
                return insufficient
            continue
        if entry.get("source") == "fraud_memory":
            findings.append(InvestigationFinding(evidence_ref=ref, source="fraud_memory",
                summary="Fragmento documental recuperado; debe interpretarse como documentación, "
                        "no como hecho del caso.", facts={key: value for key, value in entry.items()
                        if key not in {"source", "summary"}}).model_dump())
            continue
        facts = {key: value for key, value in entry.items()
                 if key not in {"source", "summary", "evidence_ref"}
                 and isinstance(value, (str, int, float, bool, type(None)))}
        findings.append(InvestigationFinding(evidence_ref=ref, source=entry["source"],
            summary=entry["summary"], facts=facts).model_dump())

    if not findings:
        return insufficient
    if comparison_result is not None:
        from fraudguard.investigator_compare import comparison_facts
        facts = comparison_facts(comparison_result)
        distribution = comparison_result.get("category_distribution", {})
        priorities = comparison_result.get("priority_distribution", {})
        common_rules = comparison_result.get("common_rules", [])
        score_distribution = comparison_result.get("score_distribution", {})
        hitl = comparison_result.get("human_review", {}).get("percentage")
        hitl_label = f"{hitl:.1f}%" if isinstance(hitl, (int, float)) else "no disponible"
        score_range = (f"{score_distribution['minimum']:.3f}–{score_distribution['maximum']:.3f}"
                       if score_distribution.get("minimum") is not None
                       and score_distribution.get("maximum") is not None else "no disponible")
        highest = ", ".join(score_distribution.get("highest_scoring_cases", [])) or "no disponible"
        response = (f"Comparación determinista de {comparison_result['case_count']} casos. "
            f"Categorías: {', '.join(f'{key}: {value}' for key, value in distribution.items()) or 'sin datos'}. "
            f"Prioridades: {', '.join(f'{key}: {value}' for key, value in priorities.items()) or 'sin datos'}. "
            f"Reglas comunes: {', '.join(common_rules) if common_rules else 'ninguna registrada en todos los casos'}. "
            f"Rango de scores de modelo: {score_range}; valor(es) máximo(s) en: {highest}. "
            f"Revisión humana requerida: {hitl_label}. "
            "Los conteos corresponden a casos seleccionados, no a clientes únicos; no se infieren vínculos entre casos.")
        # Attach aggregate values to the first authorized per-case reference, not model prose.
        if findings:
            findings[0]["facts"].update(facts)
    else:
        if is_rule_explanation:
            rule_findings = [item for item in findings if item.get("source") == "case"
                             and str(item.get("facts", {}).get("rule", "")).startswith("R")]
            if not rule_findings:
                return insufficient
            lines = []
            incomplete = False
            for item in rule_findings:
                facts = item["facts"]
                rule_id = facts.get("rule")
                meaning = facts.get("meaning")
                observed = facts.get("value")
                if not meaning:
                    incomplete = True
                    meaning = item["summary"]
                lines.append(f"{rule_id} — {meaning}. Evidencia registrada: {observed or 'sin detalle adicional'}.")
            response = "Reglas registradas para el caso: " + " ".join(lines)
            if incomplete:
                response += " El significado detallado no está disponible para todas las reglas."
                return "PARTIAL", response[:1200], rule_findings[:20]
            return "ANSWERED", response[:1200], rule_findings[:20]
        response = shared_answer or "Consulta completada con hechos deterministas y referencias verificables."
    return "ANSWERED", response, findings


async def investigate_case(req: InvestigationRequest | InvestigationCompareRequest | InvestigationUnifiedRequest, user: Principal,
                           audit: AuditLog | None = None) -> InvestigationResponse:
    if not config.INVESTIGATOR_ENABLED:
        raise InvestigatorDisabled("investigator_disabled")
    if not config.OPENROUTER_API_KEY:
        raise InvestigatorCredentialsMissing("investigator_provider_not_configured")
    estimated_cost = config.INVESTIGATOR_MAX_LOGICAL_CALLS * (
        config.INVESTIGATOR_MAX_INPUT_BYTES_UTF8 * config.OPENROUTER_MAX_PROMPT_PRICE
        + config.INVESTIGATOR_MAX_OUTPUT_TOKENS * config.OPENROUTER_MAX_COMPLETION_PRICE) / 1_000_000
    if (estimated_cost > config.INVESTIGATOR_MAX_COST_USD
            or estimated_cost > config.INVESTIGATOR_MAX_COST_PER_RUN_USD):
        raise InvestigatorBudgetExceeded("investigator_cost_preflight_exceeded")
    audit = audit or AuditLog()
    full_run_mode = isinstance(req, InvestigationUnifiedRequest) and req.all_cases
    unified_mode = isinstance(req, InvestigationUnifiedRequest)
    compare_mode = isinstance(req, InvestigationCompareRequest) or (
        unified_mode and not req.all_cases and len(req.case_refs) > 1)
    if full_run_mode:
        case_refs = []
        context, case_alias, catalog = build_execution_context(audit, req.run_id, req.exclude_case_refs)
    elif unified_mode and len(req.case_refs) == 1:
        case_refs = list(req.case_refs)
        context, case_alias, catalog = build_case_context(audit, req.run_id, case_refs[0])
    elif compare_mode:
        case_refs = list(req.case_refs)
        context, case_alias, catalog = build_compare_case_context(audit, req.run_id, case_refs)
    else:
        case_refs = [req.case_ref]
        context, case_alias, catalog = build_case_context(audit, req.run_id, req.case_ref)
    engine = make_engine(config.DB_URL)
    if not schema_available(engine):
        engine.dispose()
        raise InvestigatorSchemaUnavailable("investigator_schema_unavailable")
    investigation_id = uuid.uuid4().hex
    audit_store = InvestigatorAuditStore(engine)
    try:
        session_state = audit_store.reserve_session_budget(config.INVESTIGATOR_SESSION_ID,
            config.INVESTIGATOR_SESSION_BUDGET_USD, investigation_id,
            config.INVESTIGATOR_MAX_COST_PER_RUN_USD)
    except ValueError as exc:
        engine.dispose()
        reason = str(exc) if str(exc).startswith("investigator_session_") else "investigator_budget_rejected"
        raise InvestigatorBudgetExceeded(reason) from exc
    digest = lambda value: hmac.new((config.HASH_SALT or investigation_id).encode(),
                                    str(value).encode(), hashlib.sha256).hexdigest()[:32]
    investigator = Investigator(planner=OpenRouterToolPlanner(config.INVESTIGATOR_MODEL),
                                audit=audit_store)
    result = None
    try:
        result = await investigator.investigate(question=req.question, context=context, role=user.role,
            analyst_ref=digest(user.subject), case_scope_ref=digest(
                f"{req.run_id}:{','.join(case_refs) if case_refs else 'FULL_RUN'}"),
            investigation_id=investigation_id)
        rendered_status, response_text, findings = render_investigation_result(
            result, context, catalog, question=req.question)
        audit_store = investigator.audit
        response_mode = ("DETERMINISTIC_VERIFIED" if rendered_status in {"ANSWERED", "PARTIAL"}
                         else "INSUFFICIENT")
        if rendered_status in {"ANSWERED", "PARTIAL"}:
            audit_store.persist_findings(investigation_id, findings)
        audit_store.update_rendered_result(investigation_id, rendered_status, response_mode)
        budget = result.get("budget", {})
        session_state = audit_store.settle_session_budget(investigation_id,
            budget.get("cost_actual_usd"), int(budget.get("http_requests", 0)))
    except Exception:
        # Release only when no HTTP request was emitted; unknown spend is charged at the reservation cap.
        try:
            emitted, reported_cost = audit_store.http_request_summary(investigation_id)
            if result is not None:
                budget = result.get("budget", {})
                emitted = max(emitted, int(budget.get("http_requests", 0)))
                if budget.get("cost_complete") and budget.get("cost_reported_sum_usd") is not None:
                    reported_cost = float(budget["cost_reported_sum_usd"])
            audit_store.settle_session_budget(investigation_id, reported_cost, emitted)
        except Exception:
            pass
        raise
    finally:
        engine.dispose()
    availability = context["tools"].get("get_data_availability", {})
    data_gaps = ([name for name, state in (("fraud_dna_unavailable", availability.get("fraud_dna")),
                                           ("fraud_network_unavailable", availability.get("fraud_network")),
                                           ("fraud_memory_unavailable", availability.get("fraud_memory")))
                  if state != "AVAILABLE"] if not compare_mode and not full_run_mode else
                 ([f"missing_{field}" for field in context["comparison"].get("missing_fields", [])]
                  if compare_mode else [f"missing_{field}" for field in context["execution_summary"].get("missing_fields", {})]))
    response_limitations = list(result.get("limitations", []))
    if compare_mode:
        response_limitations.extend(context["comparison"].get("limitations", []))
    if full_run_mode:
        response_limitations.extend(context["execution_summary"].get("limitations", []))
    return InvestigationResponse(
        investigation_id=result["investigation_id"], case_ref=case_alias,
        mode="FULL_RUN" if full_run_mode else ("COMPARE_CASES" if compare_mode else "SINGLE_CASE"),
        case_refs=case_refs,
        status=rendered_status,
        response_mode=response_mode,
        response=response_text, tools_used=list(dict.fromkeys(
            item.get("tool") for item in result.get("consulted_tools", []) if item.get("tool"))),
        findings=findings,
        data_gaps=data_gaps,
        limitations=(list(dict.fromkeys(response_limitations)) or
                     (["no_sufficient_verified_rendered_evidence"] if rendered_status != "ANSWERED" else [])),
        budget={**result["budget"],
            "deadline_seconds": config.INVESTIGATOR_DEADLINE_SECONDS, **session_state})


def case_availability(run_id: str, case_ref: str, user: Principal,
                      audit: AuditLog | None = None) -> dict:
    if user.role not in {"analista", "administrador"}:
        raise PermissionError("investigator_role_denied")
    context, _, _ = build_case_context(audit or AuditLog(), run_id, case_ref)
    availability = context["tools"]["get_data_availability"]
    enabled = config.INVESTIGATOR_ENABLED
    provider_ready = bool(config.OPENROUTER_API_KEY)
    return {"run_id": run_id, "case_ref": case_ref,
        "investigator_status": "READY" if enabled and provider_ready else
            ("DISABLED" if not enabled else "PROVIDER_UNCONFIGURED"),
        "sources": availability,
        "source_reasons": context.get("availability_reasons", {}),
        "suggested_questions": [
            *(["Summarize this case and its recorded evidence."] if availability["case_evidence"] in {"AVAILABLE", "NO_FINDINGS"} else []),
            *(["What behavioral changes are present in this profile?"] if availability["fraud_dna"] == "AVAILABLE" else []),
            *(["What devices or cards are shared with other entities?"] if availability["fraud_network"] == "AVAILABLE" else []),
            *(["Which authorized policy or rule documentation applies?"] if availability["fraud_memory"] == "AVAILABLE" else []),
        ]}
