from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from fraudguard.resolution_agent import (
    ResolutionSynthesisContractError,
    ResolutionSynthesisParseError,
    _parse_final_synthesis_response,
    _safe_exception_location,
)


def _proposal(case_ref: str) -> dict:
    return {"case_ref": case_ref, "action": "CONTINUE_INVESTIGATION",
        "evidence_refs": [f"EV-{case_ref}"], "reason_code": "signals_need_review",
        "rationale_codes": ["rule_signal_requires_context"]}


def _response(content: str, *, finish_reason="stop", output_tokens=25):
    return SimpleNamespace(content=content, response_metadata={
        "finish_reason": finish_reason, "model_name": "synthetic-model", "provider": "fixture"},
        usage_metadata={"input_tokens": 100, "output_tokens": output_tokens})


def test_synthesis_parser_accepts_valid_structured_response_for_three_cases():
    body = json.dumps({"proposals": [_proposal(f"CASE-{n:04d}") for n in (1, 2, 3)]})
    result = _parse_final_synthesis_response(_response(body), max_output_tokens=4000)
    assert len(result.proposals) == 3
    assert result.provider_metadata["finish_reason"] == "stop"
    assert result.provider_metadata["output_limit_reached"] is False


def test_synthesis_parser_rejects_incomplete_schema_and_retains_finish_reason():
    with pytest.raises(ResolutionSynthesisContractError) as raised:
        _parse_final_synthesis_response(_response("{}"), max_output_tokens=4000)
    assert raised.value.provider_metadata["finish_reason"] == "stop"
    assert raised.value.safe_errors


def test_synthesis_parser_classifies_finish_reason_length_as_truncation():
    with pytest.raises(ResolutionSynthesisParseError) as raised:
        _parse_final_synthesis_response(_response('{"proposals":[', finish_reason="length"),
                                        max_output_tokens=4000)
    assert raised.value.code == "resolution_final_json_truncated"
    assert raised.value.original_exception_type == "FinishReasonLength"
    assert raised.value.provider_metadata["finish_reason"] == "length"


def test_synthesis_parser_flags_output_limit_even_without_finish_reason():
    with pytest.raises(ResolutionSynthesisParseError) as raised:
        _parse_final_synthesis_response(_response('{"proposals":[', output_tokens=4000),
                                        max_output_tokens=4000)
    assert raised.value.code == "resolution_final_json_truncated"
    assert raised.value.provider_metadata["output_limit_reached"] is True


def test_synthesis_parser_reports_invalid_json_without_masking_decode_error():
    with pytest.raises(ResolutionSynthesisParseError) as raised:
        _parse_final_synthesis_response(_response("not-json"), max_output_tokens=4000)
    assert raised.value.code == "resolution_final_json_invalid"
    assert raised.value.original_exception_type == "JSONDecodeError"
    assert raised.value.provider_metadata["finish_reason"] == "stop"


def test_synthesis_parser_keeps_schema_error_distinct_from_json_error():
    with pytest.raises(ResolutionSynthesisContractError) as raised:
        _parse_final_synthesis_response(_response(json.dumps({"proposals": [
            {**_proposal("CASE-0001"), "action": "INVALID"}]})), max_output_tokens=4000)
    assert raised.value.original_exception_type == "ValidationError"
    assert raised.value.provider_metadata["finish_reason"] == "stop"


def test_safe_exception_location_keeps_only_nameerror_symbol_and_location():
    try:
        raise NameError("private text must not be stored", name="provider_metadata")
    except NameError as exc:
        location = _safe_exception_location(exc)
    assert location["undefined_symbol"] == "provider_metadata"
    assert location["failure_file"] == "test_resolution_synthesis.py"
    assert "private text" not in str(location)
