from __future__ import annotations

from fraudguard.investigator_analytics import (
    finding_catalog_entry,
    get_common_rule_patterns,
    get_score_distribution,
)
from fraudguard.investigator_service import render_investigation_result


NAMESPACE = "fallback-test"


def _tool_evidence(*, rules: bool = True, scores: bool = True):
    records = [
        {"case_ref": f"CASE-{index:04d}", "model_score": score,
         "rule_score": score / 2, "rules": ([{"rule_id": "R07", "name": "Cliente sin historial"}]
         if rules and index % 2 else []), "missing_fields": []}
        for index, score in enumerate((0.21, 0.42, 0.73, 0.91), start=1)
    ]
    outputs = []
    catalog = {}
    if rules:
        output = get_common_rule_patterns(records, {}, None, 5, NAMESPACE)
        outputs.append({"tool": "get_common_rule_patterns", "result": output})
        catalog[output["evidence_ref"]] = finding_catalog_entry(
            "get_common_rule_patterns", output, NAMESPACE)
    if scores:
        output = get_score_distribution(records, "model_score", {}, NAMESPACE)
        outputs.append({"tool": "get_score_distribution", "result": output})
        catalog[output["evidence_ref"]] = finding_catalog_entry(
            "get_score_distribution", output, NAMESPACE)
    return outputs, catalog


def _render(question: str, topics: list[str], *, rules: bool = True, scores: bool = True):
    outputs, catalog = _tool_evidence(rules=rules, scores=scores)
    result = {"status": "INSUFFICIENT", "investigation_id": "a" * 32,
        "intent": "ANALYSIS", "topics": topics,
        "limitations": ["insufficient_verified_evidence"], "findings": [],
        "claims": [], "consulted_tools": outputs}
    return render_investigation_result(result, {"evidence_namespace": NAMESPACE}, catalog, question)


def test_rule_frequency_query_uses_rule_frequency_evidence():
    status, text, findings = _render("¿Cuál es la frecuencia de reglas?", ["RULE_FREQUENCY"])
    assert status == "ANSWERED"
    assert "frecuencia por caso" in text.lower()
    assert findings[0]["facts"]["analysis_tool"] == "get_common_rule_patterns"


def test_score_distribution_query_does_not_return_rule_frequency():
    status, text, findings = _render("¿Cuál es la distribución de scores?",
                                     ["RULE_FREQUENCY", "SCORE_DISTRIBUTION"])
    assert status == "ANSWERED"
    assert "media=" in text and "máximo=" in text
    assert "casos de" not in text
    assert [item["facts"]["analysis_tool"] for item in findings] == ["get_score_distribution"]


def test_score_maximum_query_returns_the_maximum():
    status, text, findings = _render("¿Cuál es el score máximo?", ["SCORE_DISTRIBUTION"])
    assert status == "ANSWERED"
    assert "score máximo" in text
    assert "0.91" in text
    assert findings[0]["facts"]["analysis_tool"] == "get_score_distribution"


def test_compound_rule_and_score_filter_fails_closed():
    status, _text, findings = _render(
        "¿Cuántos casos tienen R07 y model_score superior a 0.70?",
        ["RULE_FREQUENCY", "SCORE_DISTRIBUTION"])
    assert status == "INSUFFICIENT"
    assert findings == []


def test_unique_customer_count_without_compatible_tool_is_insufficient():
    status, _text, findings = _render("¿Cuántos clientes únicos hay?", ["RULE_FREQUENCY"])
    assert status == "INSUFFICIENT"
    assert findings == []


def test_current_question_overrides_topics_carried_from_prior_turns():
    status, text, findings = _render("¿Cuál es la distribución de scores?",
                                     ["RULE_FREQUENCY", "SCORE_DISTRIBUTION"])
    assert status == "ANSWERED"
    assert "media=" in text
    assert "reglas" not in text.lower()
    assert len(findings) == 1


def test_synthesis_failure_falls_back_only_when_relevant_evidence_exists():
    relevant = _render("¿Cuál es la distribución de scores?", ["SCORE_DISTRIBUTION"],
                       rules=False, scores=True)
    absent = _render("¿Cuál es la distribución de scores?", ["SCORE_DISTRIBUTION"],
                     rules=True, scores=False)
    assert relevant[0] == "ANSWERED" and "media=" in relevant[1]
    assert absent[0] == "INSUFFICIENT" and absent[2] == []


def test_fallback_marks_multi_topic_question_partial_when_one_dimension_missing():
    status, text, findings = _render(
        "Dame la frecuencia de reglas y la distribución de scores",
        ["RULE_FREQUENCY", "SCORE_DISTRIBUTION"], rules=True, scores=False)
    assert status == "PARTIAL"
    assert "frecuencia" in text.lower()
    assert "distribución de scores" in text.lower()
    assert len(findings) == 1
