from __future__ import annotations

import pytest
from pydantic import ValidationError


def test_final_response_contract_accepts_6000_characters_without_changing_status():
    from fraudguard.schemas import InvestigationResponse, INVESTIGATION_RESPONSE_MAX_CHARS

    assert INVESTIGATION_RESPONSE_MAX_CHARS == 6000
    response = InvestigationResponse(
        investigation_id="a" * 32,
        case_ref="CASE-0001",
        status="PARTIAL",
        response_mode="DETERMINISTIC_VERIFIED",
        intent="ANALYSIS",
        response="x" * INVESTIGATION_RESPONSE_MAX_CHARS,
        budget={"logical_calls": 0, "http_requests": 0, "tool_calls": 0,
                "iterations": 0, "deadline_seconds": 180},
    )
    assert response.status == "PARTIAL"
    assert len(response.response) == 6000

    with pytest.raises(ValidationError):
        InvestigationResponse(
            investigation_id="a" * 32,
            case_ref="CASE-0001",
            status="PARTIAL",
            response_mode="DETERMINISTIC_VERIFIED",
            intent="ANALYSIS",
            response="x" * 6001,
            budget={"logical_calls": 0, "http_requests": 0, "tool_calls": 0,
                    "iterations": 0, "deadline_seconds": 180},
        )


def test_final_response_overflow_ends_at_a_complete_sentence_and_discloses_omission():
    from fraudguard.investigator_service import _bounded_investigation_response
    from fraudguard.schemas import INVESTIGATION_RESPONSE_MAX_CHARS

    source = "Primera oración completa. " + "B" + ("b" * 7000) + ". Segunda oración completa."
    bounded = _bounded_investigation_response(source)

    assert len(bounded) <= INVESTIGATION_RESPONSE_MAX_CHARS
    assert bounded.startswith("Primera oración completa.")
    assert bounded.endswith("]")
    assert "Se omitió el contenido restante" in bounded
    assert "Primera oración completa. " not in bounded


def test_final_response_overflow_uses_complete_claim_boundary_when_available():
    from fraudguard.investigator_service import _bounded_investigation_response
    from fraudguard.schemas import INVESTIGATION_RESPONSE_MAX_CHARS

    first_claim = "A" * 4500
    source = first_claim + "\n\n" + ("B" * 3000)
    bounded = _bounded_investigation_response(source)

    assert len(bounded) <= INVESTIGATION_RESPONSE_MAX_CHARS
    assert bounded.startswith(first_claim)
    assert "B" * 20 not in bounded
    assert "Se omitió el contenido restante" in bounded
