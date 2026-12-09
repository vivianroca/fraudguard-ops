"""Isolated PostgreSQL upgrade check; enabled only with an explicitly supplied test URL."""
from __future__ import annotations

import os

import pytest


@pytest.mark.skipif(not os.getenv("FRAUDGUARD_TEST_POSTGRES_URL"),
                    reason="requires an isolated PostgreSQL test database")
def test_postgres_additive_upgrade_preserves_history_and_supports_context(monkeypatch):
    from sqlalchemy import inspect, text
    from fraudguard import config
    from fraudguard.investigator_context import (AnalyticalContext, AnalyticalGroup,
        context_digest, empty_context)
    from fraudguard.investigator_conversation import (issue_continuity_token,
        verify_continuity_token)
    from fraudguard.investigator_store import (InvestigatorAuditStore, create_schema,
        make_engine, schema_available)

    monkeypatch.setattr(config, "HASH_SALT", "synthetic-postgres-context-salt")
    engine = make_engine(os.environ["FRAUDGUARD_TEST_POSTGRES_URL"])
    try:
        create_schema(engine)
        store = InvestigatorAuditStore(engine)
        analyst_ref, case_scope = "a" * 32, "b" * 32
        investigation_id = "c" * 32
        ref = "CASE-EV-1234567890ABCDEF"
        store.begin(investigation_id, analyst_ref, case_scope, "CASE-0001", "offline-fixture")
        store.persist_findings(investigation_id, [{"evidence_ref": ref, "source": "case",
            "summary": "Persisted historical finding", "facts": {"score": 0.7}}])

        conversation_id = "d" * 32
        history = [{"role": "user", "content": "hola", "evidence_refs": []},
                   {"role": "assistant", "content": "Hola", "evidence_refs": []}]
        legacy_token = issue_continuity_token(conversation_id=conversation_id,
            analyst="e" * 64, scope="f" * 64, history=history, turn_count=1)
        assert verify_continuity_token(legacy_token, conversation_id=conversation_id,
            analyst="e" * 64, scope="f" * 64, history=history,
            analytical_context_digest=context_digest(empty_context())) == 1

        # Model a pre-feature installation: old investigation/findings remain while
        # the new tables are absent. create_schema must add only the feature tables.
        with engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS investigator_context_events CASCADE"))
            connection.execute(text("DROP TABLE IF EXISTS investigator_analytical_context CASCADE"))
        create_schema(engine)
        assert schema_available(engine)
        assert store.load_authorized_historical_findings(analyst_ref, case_scope, [ref])[ref][
            "evidence_origin"] == "authorized_prior_turn"

        # Exercise the additive upgrade where an earlier F16 draft already created
        # the event table but did not yet include the sanitized selected_tool column.
        with engine.begin() as connection:
            connection.execute(text(
                "ALTER TABLE investigator_context_events DROP COLUMN selected_tool"))
        create_schema(engine)
        assert "selected_tool" in {column["name"] for column in
            inspect(engine).get_columns("investigator_context_events")}

        scope_ref = "1" * 64
        empty = empty_context()
        initial_digest = context_digest(empty)
        group = AnalyticalGroup(group_id="2" * 24, name="Validated subgroup",
            definition="Allowlisted category filter", case_aliases=["CASE-0001"],
            filters={"category": ["Synthetic"]}, parent_population_count=1,
            parent_scope_ref=scope_ref, metrics_discussed=["model_score"],
            evidence_refs=["RUN-EV-AN-1234567890ABCDEFABCD"],
            source_investigation_id=investigation_id, source_turn=1,
            provenance="validated_analytical_filter")
        current = AnalyticalContext(turn_count=1, groups=[group],
            active_group_id=group.group_id).model_dump(mode="json")
        saved = store.append_analytical_context("3" * 64, analyst_ref, scope_ref,
            current, initial_digest, investigation_id)
        restored = store.load_analytical_context("3" * 64, analyst_ref, scope_ref)
        assert restored["digest"] == saved["digest"]
        assert restored["state"]["groups"][0]["case_aliases"] == ["CASE-0001"]
        signed_snapshot_token = issue_continuity_token(conversation_id=conversation_id,
            analyst="e" * 64, scope="f" * 64, history=history, turn_count=1,
            analytical_context_digest=saved["digest"])
        assert verify_continuity_token(signed_snapshot_token,
            conversation_id=conversation_id, analyst="e" * 64, scope="f" * 64,
            history=history, analytical_context_digest=saved["digest"]) == 1
        with pytest.raises(ValueError, match="analytical_context_mismatch"):
            verify_continuity_token(legacy_token, conversation_id=conversation_id,
                analyst="e" * 64, scope="f" * 64, history=history,
                analytical_context_digest=saved["digest"])
        assert store.load_authorized_historical_findings(analyst_ref, case_scope, [ref])[ref][
            "summary"] == "Persisted historical finding"
    finally:
        engine.dispose()
