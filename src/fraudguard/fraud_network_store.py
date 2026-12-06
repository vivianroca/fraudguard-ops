"""Additive immutable storage for experimental Fraud Network snapshots."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Column, Integer, MetaData, String, Table, Text, UniqueConstraint, create_engine, insert, select

from fraudguard.schemas import GraphSnapshot

NETWORK_METADATA = MetaData()
fraud_network_snapshots = Table(
    "fraud_network_snapshots", NETWORK_METADATA,
    Column("snapshot_id", String(64), primary_key=True),
    Column("as_of", String(40), nullable=False),
    Column("window_days", Integer, nullable=False),
    Column("graph_version", String(64), nullable=False),
    Column("feature_version", String(64), nullable=False),
    Column("source_id", String(128), nullable=False),
    Column("source_version", String(128), nullable=False),
    Column("identifier_namespace", String(64), nullable=False),
    Column("pseudonymization_version", String(64), nullable=False),
    Column("key_version", String(64), nullable=False),
    Column("node_count", Integer, nullable=False),
    Column("edge_count", Integer, nullable=False),
    Column("payload_json", Text, nullable=False),
    Column("created_at", String(40), nullable=False),
    UniqueConstraint("source_id", "source_version", "as_of", "window_days", "graph_version",
                     "key_version",
                     name="uq_fraud_network_snapshot_version"),
)


class SnapshotConflict(RuntimeError):
    pass


def create_schema(engine) -> None:
    NETWORK_METADATA.create_all(engine, checkfirst=True)


def make_engine(database_url: str):
    return create_engine(database_url, future=True, pool_pre_ping=True)


def persist_snapshot(engine, snapshot: GraphSnapshot) -> bool:
    payload = snapshot.model_dump_json()
    row = {"snapshot_id": snapshot.snapshot_id, "as_of": snapshot.as_of.isoformat(),
           "window_days": snapshot.window_days, "graph_version": snapshot.graph_version,
           "feature_version": snapshot.feature_version, "source_id": snapshot.source_id,
           "source_version": snapshot.source_version, "identifier_namespace": snapshot.identifier_namespace,
           "pseudonymization_version": snapshot.pseudonymization_version, "key_version": snapshot.key_version,
           "node_count": len(snapshot.nodes), "edge_count": len(snapshot.edges), "payload_json": payload,
           "created_at": datetime.now(timezone.utc).isoformat()}
    with engine.begin() as conn:
        existing = conn.execute(select(fraud_network_snapshots).where(
            fraud_network_snapshots.c.snapshot_id == snapshot.snapshot_id)).mappings().first()
        if existing:
            if existing["payload_json"] != payload:
                raise SnapshotConflict("snapshot ID reused with different content")
            return False
        conn.execute(insert(fraud_network_snapshots).values(**row))
    return True
