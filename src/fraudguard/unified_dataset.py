"""Durable source lineage for explicitly imported unified synthetic cuts.

This table is additive to the operational audit schema. It records provenance for
an imported run without changing the original operational filename or case rows.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Column, Integer, MetaData, String, Table, UniqueConstraint, inspect, select

UNIFIED_METADATA = MetaData()
unified_dataset_lineage = Table(
    "unified_dataset_lineage", UNIFIED_METADATA,
    Column("operational_run_id", String(32), primary_key=True),
    Column("source_id", String(128), nullable=False),
    Column("source_version", String(128), nullable=False),
    Column("dataset_namespace", String(64), nullable=False),
    Column("key_version", String(128), nullable=False),
    Column("pseudonymization_version", String(64), nullable=False),
    Column("dataset_hash", String(64), nullable=False),
    Column("cut_hash", String(64), nullable=False),
    Column("original_filename", String(255), nullable=False),
    Column("as_of", String(40), nullable=False),
    Column("case_count", Integer, nullable=False),
    Column("display_name", String(128), nullable=False),
    Column("manifest_hash", String(64), nullable=False),
    Column("created_at", String(40), nullable=False),
    UniqueConstraint("source_id", "source_version", "cut_hash", name="uq_unified_dataset_cut_lineage"),
)


def create_schema(engine) -> None:
    """Create only the additive lineage table; no existing table is altered."""
    UNIFIED_METADATA.create_all(engine, checkfirst=True)


def get_lineage_by_cut(engine, source_id: str, source_version: str, cut_hash: str):
    create_schema(engine)
    with engine.connect() as connection:
        row = connection.execute(select(unified_dataset_lineage).where(
            unified_dataset_lineage.c.source_id == source_id,
            unified_dataset_lineage.c.source_version == source_version,
            unified_dataset_lineage.c.cut_hash == cut_hash)).mappings().first()
    return dict(row) if row else None


def data_as_of_for_run(engine, operational_run_id: str, fallback: str | None = None) -> str | None:
    """Use an imported cut's declared data as-of; retain operational start for legacy runs."""
    if "unified_dataset_lineage" not in set(inspect(engine).get_table_names()):
        return fallback
    with engine.connect() as connection:
        value = connection.execute(select(unified_dataset_lineage.c.as_of).where(
            unified_dataset_lineage.c.operational_run_id == operational_run_id)).scalar_one_or_none()
    return value or fallback


def serialize_lineage(row: dict) -> dict:
    """Frontend-safe provenance contract; source paths and secrets are never included."""
    return {
        "display_name": row["display_name"],
        "source_id": row["source_id"],
        "source_version": row["source_version"],
        "namespace": row["dataset_namespace"],
        "key_version": row["key_version"],
        "pseudonymization_version": row["pseudonymization_version"],
        "dataset_hash": row["dataset_hash"],
        "cut_hash": row["cut_hash"],
        "original_filename": row["original_filename"],
        "as_of": row["as_of"],
        "case_count": row["case_count"],
        "manifest_hash": row["manifest_hash"],
    }
