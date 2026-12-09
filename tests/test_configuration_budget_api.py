from __future__ import annotations

from sqlalchemy import select
import pytest
from pydantic import ValidationError


def test_investigator_budget_preview_is_read_only_and_apply_uses_authenticated_actor(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from fraudguard import api, config
    from fraudguard.investigator_store import (InvestigatorAuditStore, create_schema,
        investigator_budget_adjustments, make_engine)

    db_path = tmp_path / "budget-api-fixture.sqlite"
    monkeypatch.setattr(config, "DB_URL", f"sqlite:///{db_path}")
    monkeypatch.setattr(config, "INVESTIGATOR_SESSION_ID", "synthetic-budget-session")
    monkeypatch.setattr(config, "INVESTIGATOR_SESSION_BUDGET_USD", 10.0)
    engine = make_engine(config.DB_URL)
    create_schema(engine)
    store = InvestigatorAuditStore(engine)
    store.reserve_session_budget(config.INVESTIGATOR_SESSION_ID, .50, "a" * 32, .10)
    store.settle_session_budget("a" * 32, .02, 1)
    engine.dispose()

    request = api.InvestigatorBudgetChangeRequest(expected_current_usd=.50,
        new_total_usd=10.0, reason="Synthetic fixture budget preview")
    principal = SimpleNamespace(subject="authorized-admin-fixture", role="administrador")
    preview = api.preview_investigator_budget(request, _=principal)
    assert preview["requested_increase_usd"] == pytest.approx(9.50)
    assert preview["confirmed_consumption_usd"] == pytest.approx(.02)
    assert preview["reserved_and_unknown_exposure_usd"] == 0
    assert preview["projected_balance_usd"] == pytest.approx(9.98)

    after_preview_engine = make_engine(config.DB_URL)
    before = InvestigatorAuditStore(after_preview_engine).session_budget_status(
        config.INVESTIGATOR_SESSION_ID, 10.0)
    assert before["session_budget_usd"] == .50
    after_preview_engine.dispose()
    result = api.apply_investigator_budget(request, user=principal)
    assert result["session_budget_usd"] == 10.0
    engine = make_engine(config.DB_URL)
    with engine.connect() as conn:
        adjustment = conn.execute(select(investigator_budget_adjustments)).mappings().one()
    assert adjustment["reason"].startswith("admin:authorized-admin-fixture | ")
    assert adjustment["spent_at_adjustment_usd"] == pytest.approx(.02)
    engine.dispose()


def test_investigator_budget_request_accepts_ten_and_rejects_above_ten():
    from fraudguard.api import InvestigatorBudgetChangeRequest

    request = InvestigatorBudgetChangeRequest(expected_current_usd=2.0,
        new_total_usd=10.0, reason="Synthetic fixture increase")
    assert request.new_total_usd == 10.0
    with pytest.raises(ValidationError):
        InvestigatorBudgetChangeRequest(expected_current_usd=2.0,
            new_total_usd=10.01, reason="Synthetic fixture over limit")
