"""Deterministic, temporal heterogeneous transaction network (experimental only).

No graph metric is a fraud probability. Customer-to-customer projection is used only for
community structure and projected centrality; event frequency is never interpreted as distance.
"""
from __future__ import annotations

import hashlib
import json
import math
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable

try:
    import networkx as nx
except ImportError:  # Keep the operational API importable when the optional experiment is off.
    nx = None

from fraudguard.fraud_dna import data_quality_gate
from fraudguard.schemas import (
    EntityNeighborhood, FraudDnaEvent, FraudDnaSourceManifest, GraphEdge, GraphNode, GraphSnapshot,
    NetworkAvailability, NetworkEvidence, NetworkMetrics, NetworkWindowAvailability,
)

GRAPH_VERSION = "fraud-network-v1"
FEATURE_VERSION = "fraud-network-features-v1"
WINDOWS_DAYS = (7, 30, 90, 180)


class NetworkLimitExceeded(ValueError):
    pass


def _require_networkx() -> None:
    if nx is None:
        raise NetworkLimitExceeded("networkx_dependency_unavailable")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]


def _node_id(kind: str, namespace: str, value: str) -> str:
    # Source contract already requires explicit pseudonymization provenance; preserve the
    # pseudonymous ID to support deterministic lookups and include the namespace in the node key.
    return f"{kind}:{namespace}:{value}"


def _deduplicate(events: Iterable[FraudDnaEvent]) -> tuple[list[FraudDnaEvent], list[str]]:
    by_id: dict[str, FraudDnaEvent] = {}
    reasons: list[str] = []
    for event in events:
        prior = by_id.get(event.event_id)
        if prior is not None:
            if prior.model_dump(mode="json") != event.model_dump(mode="json"):
                reasons.append("conflicting_duplicate_event_id")
            continue
        by_id[event.event_id] = event
    return list(by_id.values()), reasons


def source_quality(events: Iterable[FraudDnaEvent], manifest: FraudDnaSourceManifest,
                   minimum_coverage_days: int = 120):
    """Reuse the DNA quality gate while allowing exact duplicate source rows to be idempotently removed."""
    raw = list(events)
    unique, reasons = _deduplicate(raw)
    if reasons:
        return None, tuple(reasons)
    if len(unique) != len(raw):
        # Validate the original row count against provenance, then validate deduplicated content.
        if len(raw) != manifest.declared_event_count:
            return None, ("declared_event_count_mismatch",)
        normalized_manifest = manifest.model_copy(update={"declared_event_count": len(unique)})
    else:
        normalized_manifest = manifest
    gate = data_quality_gate(unique, normalized_manifest, minimum_coverage_days)
    return (unique, gate) if gate.eligible else (None, gate.reasons)


def _empty(status: str, reason: str, events: int = 0, customers: int = 0) -> NetworkAvailability:
    return NetworkAvailability(status=status, reason=reason[:256], events_seen=events,
                               customers_seen=customers)


def _window_eligible(manifest: FraudDnaSourceManifest, as_of: datetime, days: int) -> bool:
    start = as_of - timedelta(days=days)
    # Coverage must fully include the requested interval. No extrapolation or history reconstruction.
    return manifest.coverage_start_at <= start and manifest.coverage_end_at >= as_of


def build_snapshot(events: Iterable[FraudDnaEvent], manifest: FraudDnaSourceManifest,
                   as_of: datetime, window_days: int, *, seed: int = 42,
                   max_nodes: int = 1000, max_edges: int = 3000,
                   max_runtime_seconds: float = 2.0,
                   max_response_bytes: int = 1_048_576) -> GraphSnapshot:
    _require_networkx()
    if window_days not in WINDOWS_DAYS:
        raise ValueError("window_days debe ser 7, 30, 90 o 180")
    if as_of.tzinfo is None or as_of.utcoffset() != timedelta(0):
        raise ValueError("as_of debe usar UTC explícito")
    if not _window_eligible(manifest, as_of, window_days):
        raise ValueError("source_coverage_insufficient_for_window")
    unique, gate_or_reasons = source_quality(events, manifest, minimum_coverage_days=120)
    if unique is None:
        raise ValueError(";".join(gate_or_reasons))
    start = as_of - timedelta(days=window_days)
    selected = sorted((e for e in unique if start <= e.event_time < as_of),
                      key=lambda event: (event.event_time, event.event_id))
    namespace = manifest.identifier_namespace
    graph = nx.Graph()
    for event in selected:
        customer = _node_id("CUSTOMER", namespace, event.entity_id)
        graph.add_node(customer, node_type="CUSTOMER", raw_id=event.entity_id)
        for kind, value, relation in (("CARD", event.card_id, "CUSTOMER_USES_CARD"),
                                      ("DEVICE", event.device_id, "CUSTOMER_USES_DEVICE")):
            if value is None:
                continue
            related = _node_id(kind, namespace, value)
            graph.add_node(related, node_type=kind, raw_id=value)
            if graph.has_edge(customer, related):
                edge = graph[customer][related]
                edge["event_count"] += 1
                edge["first_seen_at"] = min(edge["first_seen_at"], event.event_time)
                edge["last_seen_at"] = max(edge["last_seen_at"], event.event_time)
                edge["amount_total"] += event.amount
            else:
                graph.add_edge(customer, related, relation=relation, event_count=1,
                               first_seen_at=event.event_time, last_seen_at=event.event_time,
                               amount_total=event.amount)
    if graph.number_of_nodes() > max_nodes or graph.number_of_edges() > max_edges:
        raise NetworkLimitExceeded("graph_size_limit_exceeded")
    started = time.monotonic()

    # Edge support is a strength for PageRank; shortest paths and betweenness remain unweighted.
    pagerank = nx.pagerank(graph, weight="event_count") if graph else {}
    betweenness = nx.betweenness_centrality(graph, weight=None, normalized=True) if graph else {}
    degree_centrality = nx.degree_centrality(graph) if graph else {}
    components = list(nx.connected_components(graph))
    component_size = {node: len(component) for component in components for node in component}

    # Projection: customers are linked only by a shared card/device. Weight counts distinct
    # shared artifacts, never event frequency; weights are not passed as path distances.
    projection = nx.Graph()
    customers = sorted(n for n, attrs in graph.nodes(data=True) if attrs["node_type"] == "CUSTOMER")
    projection.add_nodes_from(customers)
    artifact_to_customers: dict[str, set[str]] = defaultdict(set)
    for left, right, attrs in graph.edges(data=True):
        if graph.nodes[left]["node_type"] == "CUSTOMER":
            customer, artifact = left, right
        else:
            customer, artifact = right, left
        if graph.nodes[artifact]["node_type"] in {"CARD", "DEVICE"}:
            artifact_to_customers[artifact].add(customer)
    for artifact, linked in artifact_to_customers.items():
        ordered = sorted(linked)
        projected_pairs = len(ordered) * (len(ordered) - 1) // 2
        if projection.number_of_edges() + projected_pairs > max_edges:
            raise NetworkLimitExceeded("customer_projection_edge_limit_exceeded")
        for i, left in enumerate(ordered):
            for right in ordered[i + 1:]:
                if projection.has_edge(left, right):
                    projection[left][right]["weight"] += 1
                else:
                    projection.add_edge(left, right, weight=1)
    projection_between = nx.betweenness_centrality(projection, weight=None, normalized=True) if projection else {}
    communities = nx.community.louvain_communities(projection, weight="weight", seed=seed) if projection else []
    community_id: dict[str, str] = {}
    for community in sorted(communities, key=lambda members: tuple(sorted(members))):
        cid = "community-" + _digest("|".join(sorted(community)))[:12]
        community_id.update({node: cid for node in community})

    if time.monotonic() - started > max_runtime_seconds:
        raise NetworkLimitExceeded("runtime_budget_exceeded")
    graph_nodes = [GraphNode(node_id=node, node_type=attrs["node_type"],
                             identifier_namespace=namespace,
                             pseudonymization_version=manifest.pseudonymization_version)
                   for node, attrs in sorted(graph.nodes(data=True))]
    graph_edges: list[GraphEdge] = []
    for left, right, attrs in sorted(graph.edges(data=True), key=lambda item: tuple(sorted(item[:2]))):
        customer, artifact = (left, right) if left.startswith("CUSTOMER:") else (right, left)
        edge_id = _digest("|".join(sorted((customer, artifact))) + "|" + attrs["relation"])
        graph_edges.append(GraphEdge(edge_id=edge_id, source=customer, target=artifact,
                                     relation=attrs["relation"], event_count=attrs["event_count"],
                                     first_seen_at=attrs["first_seen_at"], last_seen_at=attrs["last_seen_at"],
                                     amount_total=round(attrs["amount_total"], 8), window_days=window_days,
                                     source_id=manifest.source_id, source_version=manifest.source_version))
    metrics = [NetworkMetrics(node_id=node, degree=int(graph.degree(node)),
                              degree_centrality=float(degree_centrality.get(node, 0.0)),
                              betweenness_centrality=float(betweenness.get(node, 0.0)),
                              pagerank=float(pagerank.get(node, 0.0)),
                              component_size=component_size.get(node, 1),
                              customer_projection_betweenness=(float(projection_between[node])
                                                               if node in projection_between else None),
                              community_id=community_id.get(node)) for node in sorted(graph.nodes)]
    snapshot_id = _digest(f"{GRAPH_VERSION}|{manifest.source_id}|{manifest.source_version}|{as_of.isoformat()}|{window_days}|{manifest.pseudonymization_version}|{manifest.key_version}")
    edge_ref_by_pair = {frozenset((edge.source, edge.target)): edge.edge_id for edge in graph_edges}
    evidence: list[NetworkEvidence] = []

    def add_evidence(signal: str, node: str, value: float, refs: list[str], limitation: str) -> None:
        entity_hash = node.split(":", 2)[-1]
        eid = _digest(f"{signal}|{manifest.source_version}|{as_of.isoformat()}|{entity_hash}|{'|'.join(sorted(refs))}")
        evidence.append(NetworkEvidence(evidence_id=eid, signal_type=signal, entity_id=entity_hash,
                                        observed_value=max(0.0, float(value)), window_days=window_days,
                                        as_of=as_of, graph_version=GRAPH_VERSION,
                                        evidence_refs=sorted(set(refs))[:20], limitation=limitation))

    for artifact, linked in sorted(artifact_to_customers.items()):
        if len(linked) < 2:
            continue
        signal = "shared_device" if graph.nodes[artifact]["node_type"] == "DEVICE" else "shared_card"
        for customer in sorted(linked):
            ref = edge_ref_by_pair[frozenset((customer, artifact))]
            add_evidence(signal, customer, len(linked), [ref],
                         "Atributo pseudónimo compartido observado; no verifica identidad, legitimidad ni fraude.")
    for node, value in sorted(betweenness.items()):
        if graph.nodes[node]["node_type"] in {"CARD", "DEVICE"} and value > 0:
            refs = [edge.edge_id for edge in graph_edges if node in (edge.source, edge.target)][:20]
            if refs:
                add_evidence("bridge_entity", node, value, refs,
                             "Betweenness topológica no ponderada; no es probabilidad ni evidencia de fraude.")
    for customer in customers:
        cid = community_id.get(customer)
        members = [node for node, value in community_id.items() if value == cid] if cid else []
        refs = [edge.edge_id for edge in graph_edges if edge.source == customer][:20]
        if len(members) > 1 and refs:
            add_evidence("community_membership", customer, len(members), refs,
                         "Comunidad algorítmica por atributos compartidos; puede reflejar relaciones legítimas.")
    if graph:
        degrees = dict(graph.degree())
        maximum = max(degrees.values(), default=0)
        for node, degree in degrees.items():
            if maximum and degree == maximum:
                refs = [edge.edge_id for edge in graph_edges if node in (edge.source, edge.target)][:20]
                if refs:
                    add_evidence("connection_concentration", node, degree, refs,
                                 "Grado máximo en esta ventana; depende de cobertura y no indica fraude.")
    snapshot = GraphSnapshot(snapshot_id=snapshot_id, as_of=as_of, window_days=window_days,
                             graph_version=GRAPH_VERSION, feature_version=FEATURE_VERSION,
                             source_id=manifest.source_id, source_version=manifest.source_version,
                             identifier_namespace=namespace, pseudonymization_version=manifest.pseudonymization_version,
                             key_version=manifest.key_version, source_complete=manifest.event_stream_complete,
                             event_count=len(selected), nodes=graph_nodes, edges=graph_edges, metrics=metrics,
                             evidence=evidence,
                             communities_seed=seed)
    payload = snapshot.model_dump_json().encode("utf-8")
    if len(payload) > max_response_bytes:
        raise NetworkLimitExceeded("response_size_limit_exceeded")
    return snapshot


def analyze_windows(events: Iterable[FraudDnaEvent], manifest: FraudDnaSourceManifest,
                    as_of: datetime, *, enabled: bool = False, seed: int = 42,
                    max_nodes: int = 1000, max_edges: int = 3000,
                    max_runtime_seconds: float = 2.0,
                    max_response_bytes: int = 1_048_576) -> NetworkAvailability:
    if not enabled:
        return _empty("DISABLED", "feature_flag_off")
    if nx is None:
        return _empty("SOURCE_UNAVAILABLE", "networkx_dependency_unavailable")
    started = time.monotonic()
    event_rows = list(events)
    unique, gate_or_reasons = source_quality(event_rows, manifest)
    if unique is None:
        return _empty("SOURCE_UNAVAILABLE", ";".join(gate_or_reasons), len(event_rows))
    windows: list[NetworkWindowAvailability] = []
    for days in WINDOWS_DAYS:
        remaining = max_runtime_seconds - (time.monotonic() - started)
        if remaining <= 0:
            windows.append(NetworkWindowAvailability(window_days=days, status="SOURCE_UNAVAILABLE",
                                                      reason="runtime_budget_exceeded"))
            continue
        if not _window_eligible(manifest, as_of, days):
            windows.append(NetworkWindowAvailability(window_days=days, status="SOURCE_UNAVAILABLE",
                                                      reason="source_coverage_insufficient"))
            continue
        try:
            window_started = time.monotonic()
            snapshot = build_snapshot(unique, manifest, as_of, days, seed=seed, max_nodes=max_nodes,
                                      max_edges=max_edges, max_runtime_seconds=remaining,
                                      max_response_bytes=max_response_bytes)
        except (ValueError, NetworkLimitExceeded) as exc:
            windows.append(NetworkWindowAvailability(window_days=days, status="SOURCE_UNAVAILABLE",
                                                      reason=str(exc)[:256]))
            continue
        windows.append(NetworkWindowAvailability(window_days=days, status="AVAILABLE", snapshot=snapshot,
            snapshot_id=snapshot.snapshot_id, snapshot_event_count=snapshot.event_count,
            snapshot_node_count=len(snapshot.nodes), snapshot_edge_count=len(snapshot.edges),
            snapshot_payload_bytes=len(snapshot.model_dump_json().encode("utf-8")),
            build_elapsed_ms=round((time.monotonic() - window_started) * 1000, 3),
            evidence=snapshot.evidence))
    available = any(window.status == "AVAILABLE" for window in windows)
    result = NetworkAvailability(status="AVAILABLE" if available else "SOURCE_UNAVAILABLE",
                                 reason=None if available else "no_eligible_windows",
                                 events_seen=len(unique), customers_seen=len({e.entity_id for e in unique}),
                                 source_complete=manifest.event_stream_complete,
                                 requested_window_count=len(WINDOWS_DAYS),
                                 available_window_count=sum(w.status == "AVAILABLE" for w in windows),
                                 elapsed_ms=round((time.monotonic() - started) * 1000, 3),
                                 windows=windows)
    if len(result.model_dump_json().encode("utf-8")) > max_response_bytes:
        return _empty("SOURCE_UNAVAILABLE", "response_size_limit_exceeded", len(unique),
                      len({e.entity_id for e in unique}))
    return result


def analyze_and_persist_windows(events: Iterable[FraudDnaEvent], manifest: FraudDnaSourceManifest,
                                as_of: datetime, engine, *, enabled: bool = False, seed: int = 42,
                                max_nodes: int = 1000, max_edges: int = 3000,
                                max_runtime_seconds: float = 2.0,
                                max_response_bytes: int = 1_048_576) -> NetworkAvailability:
    """Persist each complete eligible graph and return only compact, verifiable references.

    The global response cap applies to the compact availability response. Full graph snapshots
    remain immutable in the snapshot store and retain the same per-snapshot caps.
    """
    if not enabled:
        return _empty("DISABLED", "feature_flag_off")
    if nx is None:
        return _empty("SOURCE_UNAVAILABLE", "networkx_dependency_unavailable")
    started = time.monotonic()
    event_rows = list(events)
    unique, gate_or_reasons = source_quality(event_rows, manifest)
    if unique is None:
        return _empty("SOURCE_UNAVAILABLE", ";".join(gate_or_reasons), len(event_rows))
    windows: list[NetworkWindowAvailability] = []
    from fraudguard.fraud_network_store import persist_snapshot
    for days in WINDOWS_DAYS:
        remaining = max_runtime_seconds - (time.monotonic() - started)
        if remaining <= 0:
            windows.append(NetworkWindowAvailability(window_days=days, status="SOURCE_UNAVAILABLE",
                reason="runtime_budget_exceeded"))
            continue
        if not _window_eligible(manifest, as_of, days):
            windows.append(NetworkWindowAvailability(window_days=days, status="SOURCE_UNAVAILABLE",
                reason="source_coverage_insufficient"))
            continue
        try:
            window_started = time.monotonic()
            snapshot = build_snapshot(unique, manifest, as_of, days, seed=seed, max_nodes=max_nodes,
                max_edges=max_edges, max_runtime_seconds=remaining,
                max_response_bytes=max_response_bytes)
            persist_snapshot(engine, snapshot)
        except (ValueError, NetworkLimitExceeded) as exc:
            windows.append(NetworkWindowAvailability(window_days=days, status="SOURCE_UNAVAILABLE",
                reason=str(exc)[:256]))
            continue
        except Exception:
            windows.append(NetworkWindowAvailability(window_days=days, status="SOURCE_UNAVAILABLE",
                reason="snapshot_persistence_unavailable"))
            continue
        payload_bytes = len(snapshot.model_dump_json().encode("utf-8"))
        windows.append(NetworkWindowAvailability(window_days=days, status="AVAILABLE",
            snapshot_id=snapshot.snapshot_id, snapshot_event_count=snapshot.event_count,
            snapshot_node_count=len(snapshot.nodes), snapshot_edge_count=len(snapshot.edges),
            snapshot_payload_bytes=payload_bytes,
            build_elapsed_ms=round((time.monotonic() - window_started) * 1000, 3)))
    available_count = sum(window.status == "AVAILABLE" for window in windows)
    result = NetworkAvailability(status="AVAILABLE" if available_count else "SOURCE_UNAVAILABLE",
        reason=None if available_count else "no_eligible_windows", events_seen=len(unique),
        customers_seen=len({event.entity_id for event in unique}), source_complete=manifest.event_stream_complete,
        requested_window_count=len(WINDOWS_DAYS), available_window_count=available_count,
        elapsed_ms=round((time.monotonic() - started) * 1000, 3), windows=windows)
    if len(result.model_dump_json().encode("utf-8")) > max_response_bytes:
        return _empty("SOURCE_UNAVAILABLE", "compact_response_size_limit_exceeded", len(unique),
            len({event.entity_id for event in unique}))
    return result


def _to_graph(snapshot: GraphSnapshot) -> nx.Graph:
    _require_networkx()
    graph = nx.Graph()
    graph.add_nodes_from((node.node_id, {"node_type": node.node_type}) for node in snapshot.nodes)
    graph.add_edges_from((edge.source, edge.target, {"edge_id": edge.edge_id,
                                                    "relation": edge.relation,
                                                    "event_count": edge.event_count})
                         for edge in snapshot.edges)
    return graph


def get_entity_metrics(snapshot: GraphSnapshot, entity_id: str) -> NetworkMetrics | None:
    node = _node_id("CUSTOMER", snapshot.identifier_namespace, entity_id)
    return next((metric for metric in snapshot.metrics if metric.node_id == node), None)


def get_neighbors(snapshot: GraphSnapshot, entity_id: str, depth: int = 1, *, max_depth: int = 2) -> EntityNeighborhood:
    if depth < 0 or depth > min(2, max_depth):
        raise NetworkLimitExceeded("depth_limit_exceeded")
    node = _node_id("CUSTOMER", snapshot.identifier_namespace, entity_id)
    graph = _to_graph(snapshot)
    if node not in graph:
        return EntityNeighborhood(entity_id=entity_id, depth=depth, node_ids=[], edge_ids=[])
    visited = {node}; frontier = {node}
    for _ in range(depth):
        frontier = {neighbor for current in frontier for neighbor in graph.neighbors(current)} - visited
        visited.update(frontier)
    edge_ids = [attrs["edge_id"] for left, right, attrs in graph.subgraph(visited).edges(data=True)]
    return EntityNeighborhood(entity_id=entity_id, depth=depth, node_ids=sorted(visited), edge_ids=sorted(edge_ids))


def shared_entities(snapshot: GraphSnapshot, entity_id: str, relation: str) -> list[str]:
    allowed = {"device": ("DEVICE", "CUSTOMER_USES_DEVICE"), "card": ("CARD", "CUSTOMER_USES_CARD")}
    if relation not in allowed:
        raise ValueError("relation debe ser device o card")
    kind, edge_type = allowed[relation]
    graph = _to_graph(snapshot)
    customer = _node_id("CUSTOMER", snapshot.identifier_namespace, entity_id)
    if customer not in graph:
        return []
    artifacts = {n for n in graph.neighbors(customer) if graph.nodes[n]["node_type"] == kind}
    result = set()
    for artifact in artifacts:
        result.update(n for n in graph.neighbors(artifact) if n != customer and graph.nodes[n]["node_type"] == "CUSTOMER")
    return sorted(n.split(":", 2)[-1] for n in result)


def get_community(snapshot: GraphSnapshot, entity_id: str) -> list[str]:
    metrics = get_entity_metrics(snapshot, entity_id)
    if not metrics or not metrics.community_id:
        return []
    return sorted(m.node_id for m in snapshot.metrics if m.community_id == metrics.community_id)


def shortest_path(snapshot: GraphSnapshot, source_entity_id: str, target_entity_id: str) -> list[str] | None:
    graph = _to_graph(snapshot)
    source = _node_id("CUSTOMER", snapshot.identifier_namespace, source_entity_id)
    target = _node_id("CUSTOMER", snapshot.identifier_namespace, target_entity_id)
    if source not in graph or target not in graph:
        return None
    try:
        return nx.shortest_path(graph, source, target)  # unweighted hops; frequency is not a distance
    except nx.NetworkXNoPath:
        return None


def ego_network(snapshot: GraphSnapshot, entity_id: str, depth: int = 1, *, max_depth: int = 2) -> EntityNeighborhood:
    return get_neighbors(snapshot, entity_id, depth, max_depth=max_depth)


def compare_snapshots(previous: GraphSnapshot, current: GraphSnapshot) -> list[NetworkEvidence]:
    if (previous.identifier_namespace != current.identifier_namespace
            or previous.source_id != current.source_id or previous.source_version != current.source_version
            or previous.window_days != current.window_days or previous.as_of >= current.as_of):
        raise ValueError("snapshots require matching source/window/namespace and increasing as_of")
    old = {edge.edge_id for edge in previous.edges}
    evidence: list[NetworkEvidence] = []
    for edge in current.edges:
        if edge.edge_id in old:
            continue
        customer = edge.source if edge.source.startswith("CUSTOMER:") else edge.target
        entity_id = customer.split(":", 2)[-1]
        evidence_id = _digest(f"new_connection|{current.snapshot_id}|{edge.edge_id}")
        evidence.append(NetworkEvidence(evidence_id=evidence_id, signal_type="new_connection",
                                        entity_id=entity_id, observed_value=float(edge.event_count),
                                        window_days=current.window_days, as_of=current.as_of,
                                        graph_version=current.graph_version,
                                        evidence_refs=[f"{current.snapshot_id}:{edge.edge_id}"],
                                        limitation="Nueva relación observada en la fuente; no implica fraude ni identidad compartida verificada."))
    current_ids = {edge.edge_id for edge in current.edges}
    for edge in previous.edges:
        if edge.edge_id in current_ids:
            continue
        customer = edge.source if edge.source.startswith("CUSTOMER:") else edge.target
        entity_id = customer.split(":", 2)[-1]
        evidence_id = _digest(f"structural_change|{current.snapshot_id}|{edge.edge_id}")
        evidence.append(NetworkEvidence(evidence_id=evidence_id, signal_type="structural_change",
                                        entity_id=entity_id, observed_value=float(edge.event_count),
                                        window_days=current.window_days, as_of=current.as_of,
                                        graph_version=current.graph_version,
                                        evidence_refs=[f"{previous.snapshot_id}:{edge.edge_id}"],
                                        limitation="Relación observada en snapshot previo y ausente en la ventana actual; puede deberse a expiración de ventana o cobertura, no a desconexión real."))
    return evidence
