"""Additive, immutable persistence schema for shadow Fraud DNA."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import (Column, Float, Integer, MetaData, String, Table, Text, UniqueConstraint,
                        create_engine, insert, select, Index)

from fraudguard.schemas import FraudDnaAssessment, FraudDnaEvent

DNA_METADATA = MetaData()

fraud_dna_events = Table(
    "fraud_dna_events", DNA_METADATA,
    Column("event_id", String(128), primary_key=True),
    Column("entity_id", String(128), nullable=False, index=True),
    Column("event_time", String(40), nullable=False),
    Column("amount", Float, nullable=False),
    Column("product", String(32)),
    Column("card_id", String(128)),
    Column("device_id", String(128)),
    Column("region_id", String(64)),
    Column("identifier_namespace", String(64), nullable=False),
    Column("pseudonymization_version", String(64), nullable=False),
    Column("key_version", String(64), nullable=False),
    Column("source_id", String(128), nullable=False),
    Column("source_version", String(128), nullable=False),
    Column("event_role", String(16), nullable=False),
    Column("stored_at", String(40), nullable=False),
)
Index("ix_fraud_dna_events_entity_time", fraud_dna_events.c.entity_id, fraud_dna_events.c.event_time)

fraud_dna_profiles = Table(
    "fraud_dna_profiles", DNA_METADATA,
    Column("snapshot_id", String(64), primary_key=True),
    Column("entity_id", String(128), nullable=False, index=True),
    Column("as_of", String(40), nullable=False),
    Column("window_days", Integer, nullable=False),
    Column("profile_version", String(64), nullable=False),
    Column("feature_version", String(64), nullable=False),
    Column("source_id", String(128), nullable=False),
    Column("source_version", String(128), nullable=False),
    Column("identifier_namespace", String(64), nullable=False),
    Column("pseudonymization_version", String(64), nullable=False),
    Column("key_version", String(64), nullable=False),
    Column("profile_state", String(16), nullable=False),
    Column("n_observations", Integer, nullable=False),
    Column("payload_json", Text, nullable=False),
    Column("created_at", String(40), nullable=False),
    UniqueConstraint("entity_id", "as_of", "window_days", "profile_version", "feature_version",
                     "source_version", "pseudonymization_version", name="uq_fraud_dna_profile_version"),
)
Index("ix_fraud_dna_profiles_entity_asof", fraud_dna_profiles.c.entity_id, fraud_dna_profiles.c.as_of)


class SnapshotConflict(RuntimeError):
    """An immutable event or snapshot ID was reused with different content."""


def create_schema(engine) -> None:
    """Create only the two additive Fraud DNA tables; does not alter existing tables."""
    DNA_METADATA.create_all(engine, checkfirst=True)


def _event_values(event: FraudDnaEvent, role: str) -> dict:
    return {**event.model_dump(mode="json"), "event_role": role,
            "stored_at": datetime.now(timezone.utc).isoformat()}


def persist_shadow(engine, history: list[FraudDnaEvent], targets: list[FraudDnaEvent],
                   assessments: list[FraudDnaAssessment]) -> int:
    """Insert source events, evaluated events and window snapshots immutably and idempotently."""
    rows = [*(_event_values(e, "history") for e in history),
            *(_event_values(e, "assessment") for e in targets)]
    inserted = 0
    with engine.begin() as conn:
        for row in rows:
            existing = conn.execute(select(fraud_dna_events).where(
                fraud_dna_events.c.event_id == row["event_id"])).mappings().first()
            comparable = {k: v for k, v in row.items() if k != "stored_at"}
            if existing:
                old = {k: existing[k] for k in comparable}
                if old != comparable:
                    raise SnapshotConflict("event identifier reused with different content")
                continue
            conn.execute(insert(fraud_dna_events).values(**row))
            inserted += 1

        for assessment in assessments:
            for window in assessment.windows:
                window_payload = {
                    "assessment": assessment.model_dump(mode="json", exclude={"windows"}),
                    "window": window.model_dump(mode="json"),
                    "novelty": assessment.novelty.model_dump(mode="json"),
                }
                window_id = hashlib.sha256(
                    f"{assessment.snapshot_id}|{window.window_days}|{assessment.feature_version}".encode()
                ).hexdigest()[:32]
                payload = json.dumps(window_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                existing = conn.execute(select(fraud_dna_profiles).where(
                    fraud_dna_profiles.c.snapshot_id == window_id)).mappings().first()
                if existing:
                    if existing["payload_json"] != payload:
                        raise SnapshotConflict("snapshot ID reused with different content")
                    continue
                conn.execute(insert(fraud_dna_profiles).values(
                    snapshot_id=window_id, entity_id=assessment.entity_id, as_of=assessment.as_of.isoformat(),
                    window_days=window.window_days, profile_version=assessment.profile_version,
                    feature_version=assessment.feature_version, source_id=assessment.source_id,
                    source_version=assessment.source_version,
                    identifier_namespace=assessment.identifier_namespace,
                    pseudonymization_version=assessment.pseudonymization_version,
                    key_version=assessment.key_version, profile_state=assessment.profile_state.state,
                    n_observations=assessment.profile_state.n_observations, payload_json=payload,
                    created_at=datetime.now(timezone.utc).isoformat(),
                ))
                inserted += 1
    return inserted


def make_engine(database_url: str):
    return create_engine(database_url, future=True, pool_pre_ping=True)
